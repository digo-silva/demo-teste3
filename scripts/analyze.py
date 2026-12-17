#!/usr/bin/env python3
"""
analyze.py - Etapa 2 da skill aws-security-audit: motor de regras deterministico.

Le a saida do collect.py e gera, na mesma pasta da execucao:
  findings.json     achados normalizados (conta, servico, recurso, criticidade, problema, correcao...)
  versions.json     inventario de versoes (engines, runtimes, k8s, add-ons, agentes) com status
  exposure.json     superficie exposta a internet
  inventory.json    contagem de recursos por tipo/regiao + servicos sem regra dedicada
  coverage.json     ferramentas habilitadas, lacunas de permissao, erros
  llm_digest.md     resumo compacto para a etapa 3 (analise profunda com Mythos)

Uso:
  python3 analyze.py <pasta-da-execucao>
"""
import datetime as dt
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict

import adversary  # v4: cenarios Red Team / Blue Team (mesma pasta)
import frameworks  # v4: Zero Trust, defesa em profundidade, NIST CSF 2.0, ISO 27001, OWASP

NOW = dt.datetime.now(dt.timezone.utc)
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEV_PT = {"CRITICAL": "Crítica", "HIGH": "Alta", "MEDIUM": "Média", "LOW": "Baixa", "INFO": "Informativa"}

# Categoria -> (pilar, questao Well-Architected)
WA = {
    "Exposição pública": ("Segurança", "SEC05 - Proteção de recursos de rede"),
    "Identidade e acesso": ("Segurança", "SEC02/SEC03 - Identidades e permissões"),
    "Criptografia em repouso": ("Segurança", "SEC08 - Proteção de dados em repouso"),
    "Criptografia em trânsito": ("Segurança", "SEC09 - Proteção de dados em trânsito"),
    "Criptografia pós-quântica": ("Segurança", "SEC09 - Proteção de dados em trânsito (PQC)"),
    "Versões e EOL": ("Segurança", "SEC06 - Proteção de computação (patching)"),
    "Vulnerabilidades (CVE)": ("Segurança", "SEC06 - Proteção de computação (vulnerabilidades)"),
    "Recursos ociosos": ("Otimização de custos", "COST04 - Desativação de recursos / redução de superfície"),
    "Disponibilidade e backup": ("Confiabilidade", "REL09/REL10 - Backup e isolamento de falhas"),
    "Logs e monitoramento": ("Segurança", "SEC04 - Detecção e investigação"),
    "Detecção de ameaças": ("Segurança", "SEC04 - Detecção e investigação"),
    "Configuração": ("Segurança", "SEC01 - Operação segura"),
    "Well-Architected": ("Well-Architected", "Revisão no WA Tool"),
}

SECRET_RE = re.compile(r"(pass(word)?|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|credential|"
                       r"access[_-]?key|client[_-]?secret|auth)", re.I)

ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM-TLS"}
DATA_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB/DocumentDB",
              6379: "Redis", 11211: "Memcached", 9200: "OpenSearch/Elasticsearch", 9300: "Elasticsearch",
              5601: "Kibana", 9092: "Kafka", 2049: "NFS/EFS", 5439: "Redshift", 8080: "HTTP-alt/admin",
              2375: "Docker API", 2376: "Docker API TLS", 10250: "Kubelet", 6443: "Kubernetes API",
              445: "SMB", 139: "NetBIOS", 23: "Telnet", 21: "FTP", 25: "SMTP", 161: "SNMP", 389: "LDAP"}

# Datas de deprecacao de runtimes Lambda (fonte: docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html).
# Datas futuras sao previsoes da AWS e podem mudar - a etapa 3 deve revalidar.
LAMBDA_RUNTIME_DEPRECATION = {
    "nodejs": "2023-03-31", "nodejs4.3": "2020-03-05", "nodejs6.10": "2019-08-12", "nodejs8.10": "2020-03-06",
    "nodejs10.x": "2021-07-30", "nodejs12.x": "2023-03-31", "nodejs14.x": "2023-12-04",
    "nodejs16.x": "2024-06-12", "nodejs18.x": "2025-09-01", "nodejs20.x": "2026-04-30",
    "nodejs22.x": "2027-04-30", "nodejs24.x": "2028-04-30",
    "python2.7": "2021-07-15", "python3.6": "2022-07-18", "python3.7": "2023-12-04", "python3.8": "2024-10-14",
    "python3.9": "2025-12-15", "python3.10": "2026-10-31", "python3.11": "2027-06-30",
    "python3.14": "2029-06-30",
    "ruby2.5": "2021-07-30", "ruby2.7": "2023-12-07", "ruby3.2": "2026-03-31", "ruby3.3": "2027-03-31",
    "ruby3.4": "2028-03-31",
    "java8": "2024-01-08", "go1.x": "2024-01-08", "provided": "2024-01-08",
    "dotnetcore1.0": "2019-07-30", "dotnetcore2.0": "2019-05-30", "dotnetcore2.1": "2022-01-05",
    "dotnetcore3.1": "2023-04-03", "dotnet5.0": "2022-05-10", "dotnet6": "2024-12-20", "dotnet7": "2024-05-14",
    "java25": "2029-06-30", "provided.al2023": "2029-06-30",
}

# Fim de suporte de sistemas operacionais (padrao do fornecedor; suporte pago/ESM nao considerado).
OS_EOL = [
    (r"amazon linux\s*(ami|2018|1\b)", "2023-12-31", "Amazon Linux AMI (AL1)"),
    (r"amazon linux\s*2(\b|$)(?!0)", "2026-06-30", "Amazon Linux 2"),
    (r"ubuntu\s*14\.04", "2019-04-30", "Ubuntu 14.04"), (r"ubuntu\s*16\.04", "2021-04-30", "Ubuntu 16.04"),
    (r"ubuntu\s*18\.04", "2023-05-31", "Ubuntu 18.04"), (r"ubuntu\s*20\.04", "2025-05-31", "Ubuntu 20.04"),
    (r"ubuntu\s*22\.04", "2027-06-01", "Ubuntu 22.04"),
    (r"centos.*\b(6|7)(\.|$|\s)", "2024-06-30", "CentOS 6/7"), (r"centos.*\b8(\.|$|\s)", "2021-12-31", "CentOS 8"),
    (r"red hat.*\b(6|7)(\.|$|\s)", "2024-06-30", "RHEL 6/7"),
    (r"debian.*\b(9|10)(\.|$|\s)", "2024-06-30", "Debian 9/10"), (r"debian.*\b11(\.|$|\s)", "2026-08-31", "Debian 11"),
    (r"windows server 2008", "2020-01-14", "Windows Server 2008"), (r"windows server 2012", "2023-10-10", "Windows Server 2012/R2"),
    (r"windows server 2016", "2027-01-12", "Windows Server 2016"),
    (r"suse.*\b12", "2024-10-31", "SLES 12"),
]

WEAK_ELB_POLICY = ("ELBSecurityPolicy-2015", "ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-2011",
                   "ELBSecurityPolicy-2014", "TLS-1-0", "TLS-1-1", "TLS13-1-0", "TLS13-1-1",
                   "FS-2018-06", "FS-1-1-")
WEAK_CF_MIN = {"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"}
PQ_ELB_RECOMMENDED = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"


# ---------------------------------------------------------------------------
# utilitarios
# ---------------------------------------------------------------------------

def parse_dt(v):
    if not v or v in ("N/A", "no_information", "not_supported"):
        return None
    if isinstance(v, (int, float)):
        return dt.datetime.fromtimestamp(v / (1000 if v > 1e11 else 1), dt.timezone.utc)
    s = str(v).replace("Z", "+00:00")
    try:
        d = dt.datetime.fromisoformat(s)
    except ValueError:
        try:
            d = dt.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            try:
                d = dt.datetime.strptime(s[:10], "%Y-%m-%d")
            except ValueError:
                return None
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def days_since(v):
    d = parse_dt(v)
    return (NOW - d).days if d else None


def days_until(v):
    d = parse_dt(v)
    return (d - NOW).days if d else None


def vkey(v):
    return [int(p) if p.isdigit() else p for p in re.split(r"[^0-9A-Za-z]+|(?<=\d)(?=[A-Za-z])|(?<=[A-Za-z])(?=\d)", str(v)) if p]


def vmax(vs):
    vs = [v for v in vs if v]
    if not vs:
        return None
    try:
        return max(vs, key=vkey)
    except TypeError:
        return sorted(vs)[-1]


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def load_policy(p):
    if not p:
        return None
    if isinstance(p, str):
        try:
            from urllib.parse import unquote
            p = json.loads(unquote(p)) if p.strip().startswith("%7B") else json.loads(p)
        except ValueError:
            return None
    return p


def statements(policy):
    policy = load_policy(policy)
    if not policy:
        return []
    return as_list(policy.get("Statement"))


RESTRICTIVE_COND_KEYS = ("aws:sourcearn", "aws:sourceaccount", "aws:sourcevpce", "aws:sourcevpc", "aws:principalorgid",
                         "aws:principalaccount", "aws:sourceip", "aws:principalarn", "aws:sourceorgid",
                         "aws:sourceorgpaths", "aws:principalorgpaths", "aws:userid", "sts:externalid",
                         "aws:calledvia", "kms:calleraccount", "kms:viaservice", "lambda:functionurlauthtype")


def principal_public(st):
    p = st.get("Principal")
    if p == "*":
        return True
    if isinstance(p, dict):
        for k in ("AWS", "CanonicalUser"):
            if "*" in as_list(p.get(k)):
                return True
    return False


def has_restrictive_condition(st):
    cond = st.get("Condition") or {}
    for op, kv in cond.items():
        for k in (kv or {}):
            if k.lower() in RESTRICTIVE_COND_KEYS:
                return True
    return False


def public_allow(policy):
    """Retorna statements Allow com principal publico e sem condicao restritiva."""
    return [st for st in statements(policy) if st.get("Effect") == "Allow" and principal_public(st)
            and not has_restrictive_condition(st)]


def denies_insecure_transport(policy):
    for st in statements(policy):
        if st.get("Effect") != "Deny":
            continue
        for op, kv in (st.get("Condition") or {}).items():
            if op.lower().startswith("bool"):
                for k, v in (kv or {}).items():
                    if k.lower() == "aws:securetransport" and str(as_list(v)[0]).lower() == "false":
                        return True
    return False


def is_admin_statement(st):
    if st.get("Effect") != "Allow":
        return False
    acts = [a.lower() for a in as_list(st.get("Action"))]
    res = as_list(st.get("Resource"))
    return ("*" in acts or "*:*" in acts) and "*" in res


def short_arn(arn):
    """arn:aws:ec2:r:a:instance/i-1 -> i-1 ; .../repository/api/sha256:x -> api/sha256:x ; function:nome -> nome"""
    if not arn or not str(arn).startswith("arn:"):
        return arn
    parts = str(arn).split(":", 5)
    res = parts[5] if len(parts) > 5 else parts[-1]
    if "/" in res:
        return res.split("/", 1)[1]
    if ":" in res:
        return res.split(":", 1)[1]
    return res


def categorize(text):
    t = (text or "").lower()
    rules = [
        (("quantum", "pqc", "ml-kem"), "Criptografia pós-quântica"),
        (("in transit", "in-transit", "tls", "ssl", "https", "securetransport", "plaintext", "http "), "Criptografia em trânsito"),
        (("encrypt", "kms", "at rest", "at-rest", "sse"), "Criptografia em repouso"),
        (("public", "0.0.0.0", "internet", "unrestricted", "open to", "exposed", "anonymous"), "Exposição pública"),
        (("mfa", "root", "iam", "password", "access key", "privilege", "policy", "role", "credential", "permission"), "Identidade e acesso"),
        (("backup", "multi-az", "multi az", "availability", "snapshot retention", "deletion protection", "redundan", "fault", "replica", "point-in-time", "pitr"), "Disponibilidade e backup"),
        (("log", "trail", "monitor", "flow log", "audit"), "Logs e monitoramento"),
        (("cve", "vulnerab", "package", "patch"), "Vulnerabilidades (CVE)"),
        (("version", "deprecat", "runtime", "end of", "eol", "outdated", "upgrade"), "Versões e EOL"),
        (("unused", "idle", "unattached", "underutil", "orphan", "not in use", "low utilization"), "Recursos ociosos"),
        (("guardduty", "malware", "backdoor", "trojan", "cryptocurrency", "recon", "unauthorizedaccess", "threat"), "Detecção de ameaças"),
    ]
    for keys, cat in rules:
        if any(k in t for k in keys):
            return cat
    return "Configuração"


SH_SERVICE = {
    "AwsEc2SecurityGroup": "Security Group", "AwsEc2Instance": "EC2", "AwsEc2Volume": "EBS", "AwsEc2Vpc": "VPC",
    "AwsEc2Subnet": "VPC", "AwsEc2NetworkAcl": "VPC", "AwsEc2Eip": "EC2", "AwsEc2LaunchTemplate": "EC2",
    "AwsEc2NetworkInterface": "EC2", "AwsEc2VpnConnection": "VPN", "AwsEc2TransitGateway": "VPC",
    "AwsS3Bucket": "S3", "AwsS3AccountPublicAccessBlock": "S3", "AwsIamUser": "IAM", "AwsIamRole": "IAM",
    "AwsIamPolicy": "IAM", "AwsIamGroup": "IAM", "AwsIamAccessKey": "IAM", "AwsAccount": "Conta",
    "AwsRdsDbInstance": "RDS", "AwsRdsDbCluster": "RDS", "AwsRdsDbSnapshot": "RDS", "AwsRdsDbClusterSnapshot": "RDS",
    "AwsElbv2LoadBalancer": "ELB", "AwsElbLoadBalancer": "ELB", "AwsCloudFrontDistribution": "CloudFront",
    "AwsLambdaFunction": "Lambda", "AwsEksCluster": "EKS", "AwsEcsCluster": "ECS", "AwsEcsTaskDefinition": "ECS",
    "AwsEcsService": "ECS", "AwsEcrRepository": "ECR", "AwsEcrContainerImage": "ECR", "AwsSqsQueue": "SQS",
    "AwsSnsTopic": "SNS", "AwsKmsKey": "KMS", "AwsSecretsManagerSecret": "Secrets Manager",
    "AwsCloudTrailTrail": "CloudTrail", "AwsElasticsearchDomain": "OpenSearch", "AwsOpenSearchServiceDomain": "OpenSearch",
    "AwsElastiCacheCacheCluster": "ElastiCache", "AwsElastiCacheReplicationGroup": "ElastiCache",
    "AwsApiGatewayStage": "API Gateway", "AwsApiGatewayRestApi": "API Gateway", "AwsApiGatewayV2Stage": "API Gateway",
    "AwsApiGatewayV2Api": "API Gateway", "AwsCertificateManagerCertificate": "ACM", "AwsDynamoDbTable": "DynamoDB",
    "AwsEfsFileSystem": "EFS", "AwsRedshiftCluster": "Redshift", "AwsKinesisStream": "Kinesis", "AwsMskCluster": "MSK",
    "AwsAmazonMqBroker": "Amazon MQ", "AwsCodeBuildProject": "CodeBuild", "AwsSageMakerNotebookInstance": "SageMaker",
    "AwsAutoScalingAutoScalingGroup": "Auto Scaling", "AwsAutoScalingLaunchConfiguration": "Auto Scaling",
    "AwsWafv2WebAcl": "WAF", "AwsDmsReplicationInstance": "DMS", "AwsRoute53HostedZone": "Route 53",
    "AwsStepFunctionStateMachine": "Step Functions", "AwsBackupBackupVault": "Backup", "AwsCognitoUserPool": "Cognito",
    "AwsDocumentDbCluster": "DocumentDB", "AwsNeptuneDbCluster": "Neptune", "AwsAthenaWorkGroup": "Athena",
}
CONTROL_PREFIX = {"EC2": "EC2", "S3": "S3", "IAM": "IAM", "RDS": "RDS", "ELB": "ELB", "CloudFront": "CloudFront",
                  "Lambda": "Lambda", "EKS": "EKS", "ECS": "ECS", "ECR": "ECR", "SQS": "SQS", "SNS": "SNS",
                  "KMS": "KMS", "CloudTrail": "CloudTrail", "Config": "Config", "GuardDuty": "GuardDuty",
                  "Opensearch": "OpenSearch", "ES": "OpenSearch", "ElastiCache": "ElastiCache",
                  "APIGateway": "API Gateway", "ACM": "ACM", "DynamoDB": "DynamoDB", "EFS": "EFS",
                  "Redshift": "Redshift", "Kinesis": "Kinesis", "MSK": "MSK", "MQ": "Amazon MQ",
                  "CodeBuild": "CodeBuild", "SageMaker": "SageMaker", "AutoScaling": "Auto Scaling",
                  "WAF": "WAF", "DocumentDB": "DocumentDB", "Neptune": "Neptune", "SecretsManager": "Secrets Manager",
                  "SSM": "SSM", "Backup": "Backup", "Route53": "Route 53", "Account": "Conta", "CloudWatch": "CloudWatch",
                  "Inspector": "Inspector", "Macie": "Macie", "DMS": "DMS", "StepFunctions": "Step Functions",
                  "Athena": "Athena", "EventBridge": "EventBridge", "Cognito": "Cognito", "Transfer": "Transfer Family"}

ARN_SERVICE = {"ec2": "EC2", "s3": "S3", "rds": "RDS", "elasticloadbalancing": "ELB", "lambda": "Lambda",
               "eks": "EKS", "ecs": "ECS", "ecr": "ECR", "sqs": "SQS", "sns": "SNS", "kms": "KMS", "iam": "IAM",
               "secretsmanager": "Secrets Manager", "cloudfront": "CloudFront", "es": "OpenSearch",
               "elasticache": "ElastiCache", "apigateway": "API Gateway", "acm": "ACM", "dynamodb": "DynamoDB",
               "elasticfilesystem": "EFS", "redshift": "Redshift", "kinesis": "Kinesis", "kafka": "MSK",
               "mq": "Amazon MQ", "codebuild": "CodeBuild", "sagemaker": "SageMaker", "autoscaling": "Auto Scaling",
               "route53": "Route 53", "logs": "CloudWatch Logs", "cloudtrail": "CloudTrail", "ssm": "SSM",
               "backup": "Backup", "wafv2": "WAF", "cognito-idp": "Cognito", "elasticbeanstalk": "Elastic Beanstalk",
               "transfer": "Transfer Family", "glue": "Glue", "states": "Step Functions", "events": "EventBridge"}

# servicos (prefixo de ARN) com regras dedicadas neste motor
COVERED_ARN_SERVICES = set(ARN_SERVICE) - {"states", "events"}


class Analyzer:
    def __init__(self, run_dir):
        self.dir = run_dir
        with open(os.path.join(run_dir, "meta.json")) as fh:
            self.meta = json.load(fh)
        self.raw = {}
        rawdir = os.path.join(run_dir, "raw")
        for f in os.listdir(rawdir):
            if f.endswith(".json"):
                with open(os.path.join(rawdir, f)) as fh:
                    self.raw[f[:-5]] = json.load(fh)
        self.acct = self.meta["account_id"]
        self.alias = self.meta.get("account_alias") or ""
        self.findings = []
        self._ids = set()
        self._problem = {}
        self.versions = []
        self.exposure = []
        self.gateways = {}       # inventario de endpoints por API Gateway (id -> dados)
        self.attack_paths = []   # caminhos de ataque por regra (a IA complementa em ai/attack_paths.json)
        self.graph = {"nodes": [], "edges": []}  # correlacoes entre recursos (aba Correlações)
        self.sg_world = {}       # sg_id -> lista de (porta/descricao)
        self.sg_attached = set()
        self.sg_public_attached = set()

    # ------------------------------------------------------------------
    def g(self, name):
        return (self.raw.get(name) or {}).get("global") or {}

    def each(self, name):
        for region, data in sorted((self.raw.get(name) or {}).items()):
            if region != "global" and data:
                yield region, data

    def add(self, check, service, resource, severity, category, problem, remediation, region="global",
            arn=None, evidence=None, source="Regra interna", refs=None, gateway=None):
        # v5: o id nao depende mais do texto do problema (reescrever o texto nao perde o progresso).
        # So quando a mesma regra gera dois achados diferentes no mesmo recurso o texto entra como desempate.
        legacy = hashlib.sha1(f"{self.acct}|{check}|{region}|{arn or resource}|{problem[:60]}".encode()).hexdigest()[:14]
        fid = hashlib.sha1(f"{self.acct}|{check}|{region}|{arn or resource}".encode()).hexdigest()[:14]
        if fid in self._ids:
            if self._problem.get(fid) == problem:
                return
            fid = legacy
            if fid in self._ids:
                return
        self._ids.add(fid)
        self._problem[fid] = problem
        pillar, waq = WA.get(category, ("Segurança", ""))
        self.findings.append({
            "id": fid, "account_id": self.acct, "account_alias": self.alias, "region": region,
            "service": service, "resource": resource, "resource_arn": arn, "severity": severity,
            "category": category, "problem": problem, "remediation": remediation, "check_id": check,
            "source": source, "wa_pillar": pillar, "wa_question": waq, "evidence": evidence,
            "references": refs or [], "gateway": gateway,
            **({"legacy_id": legacy} if legacy != fid else {})})

    def add_many(self, check, service, items, severity, category, problem, remediation, region="global",
                 threshold=10, label="recursos", refs=None):
        """items: lista de (resource, arn, evidence). Agrega quando passa do limite para nao poluir a tabela."""
        if not items:
            return
        if len(items) <= threshold:
            for res, arn, ev in items:
                self.add(check, service, res, severity, category, problem, remediation, region, arn, ev, refs=refs)
        else:
            self.add(check, service, f"{len(items)} {label}", severity, category, problem, remediation, region,
                     None, {"recursos": [i[0] for i in items[:200]], "total": len(items)}, refs=refs)

    def ver(self, service, resource, region, component, current, latest=None, status="ok", eol=None, note=None):
        self.versions.append({"account_id": self.acct, "service": service, "resource": resource, "region": region,
                              "component": component, "current": current, "latest": latest, "status": status,
                              "eol": eol, "note": note})

    def expose(self, kind, resource, region, endpoint, finding, reason, remediation, note="", severity="MEDIUM",
               gateway=None):
        """Superficie exposta. finding = apontamento (estado das protecoes); reason = por que esta na lista;
        remediation = correcao indicada; gateway = id do inventario de endpoints (API Gateway)."""
        self.exposure.append({"account_id": self.acct, "type": kind, "resource": resource, "region": region,
                              "endpoint": endpoint, "finding": finding, "reason": reason, "remediation": remediation,
                              "note": note, "severity": severity, "gateway": gateway})

    # ------------------------------------------------------------------
    def run(self):
        for fn in (self.network_precompute, self.c_account, self.c_iam, self.c_ec2, self.c_sg, self.c_ssm,
                   self.c_s3, self.c_elb, self.c_acm, self.c_cloudfront, self.c_route53, self.c_rds,
                   self.c_elasticache, self.c_opensearch, self.c_eks, self.c_ecs, self.c_ecr, self.c_lambda,
                   self.c_apigw, self.c_sqs, self.c_sns, self.c_kms, self.c_secrets, self.c_cloudtrail,
                   self.c_config, self.c_securityhub, self.c_guardduty, self.c_inspector, self.c_access_analyzer,
                   self.c_detect_misc, self.c_backup, self.c_dynamodb, self.c_efs, self.c_logs, self.c_data_misc,
                   self.c_app_misc, self.c_global_tools, self.c_wellarchitected, self.c_pqc_inventory,
                   self.mark_duplicates, self.attack_paths_rules, self.map_frameworks, self.red_blue,
                   self.assign_ids, self.build_graph):
            try:
                fn()
            except Exception as e:  # nunca derrubar a analise inteira por um coletor inesperado
                self.add("ENGINE.ERROR", "Motor de regras", fn.__name__, "INFO", "Configuração",
                         f"Falha ao avaliar {fn.__name__}: {type(e).__name__}: {e}",
                         "Revisar os dados brutos manualmente nesta etapa.")
        self.findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["service"], f["resource"] or ""))

    # ------------------------------------------------------------------
    def network_precompute(self):
        for region, d in self.each("ec2"):
            for e in d.get("network_interfaces", []):
                for gid in e.get("Groups", []):
                    self.sg_attached.add(gid)
                    if e.get("PublicIp"):
                        self.sg_public_attached.add(gid)
            for sg in d.get("security_groups", []):
                opens = []
                for p in sg.get("IpPermissions", []):
                    cidrs = [r.get("CidrIp") for r in p.get("IpRanges", [])] + \
                            [r.get("CidrIpv6") for r in p.get("Ipv6Ranges", [])]
                    if not any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
                        continue
                    proto = p.get("IpProtocol")
                    if proto == "-1":
                        opens.append(("ALL", None, None))
                    else:
                        opens.append((proto, p.get("FromPort"), p.get("ToPort")))
                if opens:
                    self.sg_world[sg["GroupId"]] = opens

    def sg_open_ports(self, sg_ids, ports):
        hits = []
        for gid in sg_ids or []:
            for proto, fp, tp in self.sg_world.get(gid, []):
                for port in ports:
                    if proto == "ALL" or (fp is not None and tp is not None and fp <= port <= tp) or (fp == -1):
                        hits.append(f"{gid}:{port}")
        return hits

    # ------------------------------------------------------------------
    def c_account(self):
        a = self.g("account")
        if not a:
            return
        if not a.get("alternate_contact_security"):
            self.add("ACCOUNT.SEC_CONTACT", "Conta", self.acct, "LOW", "Configuração",
                     "Contato alternativo de segurança não configurado; alertas de segurança da AWS podem não chegar ao time certo.",
                     "Configurar em Conta > Contatos alternativos > Segurança (e-mail de lista do time de segurança).")
        bpa = a.get("s3_account_public_access_block")
        if not bpa or not all(bpa.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy",
                                                     "RestrictPublicBuckets")):
            self.add("S3.ACCOUNT_BPA", "S3", "Bloqueio de acesso público (conta)", "MEDIUM", "Exposição pública",
                     "S3 Block Public Access não está totalmente habilitado no nível da conta.",
                     "Habilitar as 4 opções do Block Public Access em nível de conta (s3control put-public-access-block); "
                     "tratar exceções (sites públicos) via CloudFront + OAC.", evidence=bpa)
        if not a.get("organization"):
            self.add("ACCOUNT.NO_ORG", "Conta", self.acct, "INFO", "Configuração",
                     "Conta não pertence a um AWS Organizations (ou sem permissão para ver). Sem SCPs/guardrails centralizados.",
                     "Avaliar AWS Organizations + Control Tower com SCPs (negar desativar CloudTrail/GuardDuty, regiões não usadas, root).")

    # ------------------------------------------------------------------
    def c_iam(self):
        d = self.g("iam")
        if not d:
            return
        rep = d.get("credential_report", [])
        for row in rep:
            user = row.get("user")
            arn = row.get("arn")
            if user == "<root_account>":
                if row.get("access_key_1_active") == "true" or row.get("access_key_2_active") == "true":
                    self.add("IAM.ROOT_KEYS", "IAM", "root", "CRITICAL", "Identidade e acesso",
                             "A conta root possui access keys ativas.",
                             "Remover imediatamente as access keys da root; usar roles/IAM Identity Center.", arn=arn)
                if row.get("mfa_active") != "true":
                    self.add("IAM.ROOT_MFA", "IAM", "root", "CRITICAL", "Identidade e acesso",
                             "A conta root não tem MFA habilitado.",
                             "Habilitar MFA (preferencialmente chave física FIDO2) na root e guardar a credencial em cofre.", arn=arn)
                last = days_since(row.get("password_last_used"))
                if last is not None and last <= 30:
                    self.add("IAM.ROOT_USED", "IAM", "root", "MEDIUM", "Identidade e acesso",
                             f"A conta root foi usada há {last} dias. A root deve ser usada apenas para tarefas que exigem root.",
                             "Investigar o uso no CloudTrail; criar alarme para uso da root (EventBridge/CloudWatch).", arn=arn)
                continue
            pwd = row.get("password_enabled") == "true"
            if pwd and row.get("mfa_active") != "true":
                self.add("IAM.USER_NO_MFA", "IAM", user, "HIGH", "Identidade e acesso",
                         "Usuário IAM com acesso ao console sem MFA.",
                         "Exigir MFA (policy com aws:MultiFactorAuthPresent) ou migrar para IAM Identity Center.", arn=arn)
            for n in ("1", "2"):
                if row.get(f"access_key_{n}_active") != "true":
                    continue
                age = days_since(row.get(f"access_key_{n}_last_rotated"))
                used = days_since(row.get(f"access_key_{n}_last_used_date"))
                if age is not None and age > 90:
                    self.add("IAM.KEY_OLD", "IAM", f"{user} (key {n})", "MEDIUM", "Identidade e acesso",
                             f"Access key ativa com {age} dias sem rotação.",
                             "Rotacionar a chave (criar nova, atualizar consumidores, desativar e excluir a antiga) "
                             "ou substituir por role/OIDC.", arn=arn, evidence={"idade_dias": age, "ultimo_uso_dias": used})
                if (used is None and age is not None and age > 30) or (used is not None and used > 90):
                    self.add("IAM.KEY_UNUSED", "IAM", f"{user} (key {n})", "MEDIUM", "Recursos ociosos",
                             "Access key ativa sem uso há mais de 90 dias (ou nunca usada).",
                             "Desativar e excluir a chave não utilizada.", arn=arn, evidence={"ultimo_uso_dias": used})
            last_act = [days_since(row.get(k)) for k in ("password_last_used", "access_key_1_last_used_date",
                                                         "access_key_2_last_used_date")]
            last_act = [x for x in last_act if x is not None]
            created = days_since(row.get("user_creation_time")) or 0
            if created > 90 and (not last_act or min(last_act) > 90):
                self.add("IAM.USER_INACTIVE", "IAM", user, "LOW", "Recursos ociosos",
                         "Usuário IAM sem atividade há mais de 90 dias.",
                         "Desativar credenciais e remover o usuário se não for mais necessário.", arn=arn)
        sm = d.get("account_summary") or {}
        if sm.get("AccountMFAEnabled") == 0 and not any(r.get("user") == "<root_account>" for r in rep):
            self.add("IAM.ROOT_MFA", "IAM", "root", "CRITICAL", "Identidade e acesso",
                     "A conta root não tem MFA habilitado.", "Habilitar MFA na root.")
        for v in d.get("virtual_mfa_assigned", []):
            if "root" in (v.get("SerialNumber") or "") and ":root" in (v.get("User", {}) or {}).get("Arn", ":root"):
                self.add("IAM.ROOT_VIRTUAL_MFA", "IAM", "root", "LOW", "Identidade e acesso",
                         "A root usa MFA virtual; recomenda-se chave física (FIDO2) para a root.",
                         "Registrar chave de segurança física para a root (é possível ter até 8 dispositivos MFA).")
        pp = d.get("password_policy")
        gaps = []
        if not pp:
            gaps.append("sem política de senha")
        else:
            if (pp.get("MinimumPasswordLength") or 0) < 14:
                gaps.append(f"tamanho mínimo {pp.get('MinimumPasswordLength')} (< 14)")
            if (pp.get("PasswordReusePrevention") or 0) < 24:
                gaps.append("reuso de senha permitido (< 24)")
        if gaps:
            self.add("IAM.PASSWORD_POLICY", "IAM", "Política de senha", "MEDIUM" if not pp else "LOW",
                     "Identidade e acesso", "Política de senha fraca: " + "; ".join(gaps) + ".",
                     "Definir tamanho mínimo 14+, bloqueio de reuso 24, e preferir SSO (IAM Identity Center).", evidence=pp)

        auth = d.get("authorization") or {}
        users = auth.get("UserDetailList", [])
        if users and not d.get("saml_providers"):
            self.add("IAM.USERS_NO_SSO", "IAM", f"{len(users)} usuários IAM", "INFO", "Identidade e acesso",
                     "Acesso humano baseado em usuários IAM (credenciais de longo prazo).",
                     "Migrar acesso humano para IAM Identity Center (SSO) com credenciais temporárias.")
        local_pols = {p["Arn"]: p for p in auth.get("Policies", [])}

        def doc_is_admin(doc):
            return any(is_admin_statement(s) for s in statements(doc))

        for p in auth.get("Policies", []):
            docs = [v.get("Document") for v in p.get("PolicyVersionList", [])]
            if any(doc_is_admin(doc) for doc in docs) and p.get("AttachmentCount", 0) > 0:
                self.add("IAM.POLICY_ADMIN", "IAM", p.get("PolicyName"), "HIGH", "Identidade e acesso",
                         f"Policy gerenciada pelo cliente concede '*:*' (administrador) e está anexada a {p.get('AttachmentCount')} identidade(s).",
                         "Aplicar menor privilégio: restringir ações/recursos; usar IAM Access Analyzer para gerar policy a partir do uso real.",
                         arn=p.get("Arn"))
        admin_arns = {"arn:aws:iam::aws:policy/AdministratorAccess"}
        admin_arns |= {a for a, p in local_pols.items()
                       if any(doc_is_admin(v.get("Document")) for v in p.get("PolicyVersionList", []))}
        for u in users:
            attached = [a.get("PolicyArn") for a in u.get("AttachedManagedPolicies", [])]
            inline_admin = any(doc_is_admin(ip.get("PolicyDocument")) for ip in u.get("UserPolicyList", []))
            if set(attached) & admin_arns or inline_admin:
                self.add("IAM.USER_ADMIN", "IAM", u.get("UserName"), "HIGH", "Identidade e acesso",
                         "Usuário IAM com privilégio de administrador atribuído diretamente.",
                         "Remover admin direto; usar roles com sessão temporária e MFA, ou permission sets no Identity Center.",
                         arn=u.get("Arn"))
            elif attached or u.get("UserPolicyList"):
                self.add("IAM.USER_DIRECT_POLICY", "IAM", u.get("UserName"), "LOW", "Identidade e acesso",
                         "Policies anexadas diretamente ao usuário (em vez de grupos/roles).",
                         "Gerenciar permissões via grupos ou roles.", arn=u.get("Arn"))
        oidc_github = any("token.actions.githubusercontent.com" in (o.get("Url") or "") for o in d.get("oidc_providers", []))
        for r in auth.get("RoleDetailList", []):
            name, arn, path = r.get("RoleName"), r.get("Arn"), r.get("Path", "/")
            trust = load_policy(r.get("AssumeRolePolicyDocument"))
            sts_ = statements(trust)
            for st in sts_:
                if st.get("Effect") != "Allow":
                    continue
                if principal_public(st) and not has_restrictive_condition(st):
                    self.add("IAM.ROLE_TRUST_PUBLIC", "IAM", name, "CRITICAL", "Identidade e acesso",
                             "Trust policy permite que QUALQUER principal AWS assuma a role (Principal '*', sem condição).",
                             "Restringir o Principal a contas/roles específicas e adicionar condições (aws:PrincipalOrgID, sts:ExternalId).",
                             arn=arn, evidence=st)
                fed = as_list((st.get("Principal") or {}).get("Federated")) if isinstance(st.get("Principal"), dict) else []
                if any("token.actions.githubusercontent.com" in f for f in fed):
                    cond = json.dumps(st.get("Condition") or {}).lower()
                    if "token.actions.githubusercontent.com:sub" not in cond:
                        self.add("IAM.GITHUB_OIDC_NO_SUB", "IAM", name, "CRITICAL", "Identidade e acesso",
                                 "Role confia no OIDC do GitHub Actions sem restringir 'sub' — qualquer repositório do GitHub pode assumi-la.",
                                 "Adicionar condição StringLike token.actions.githubusercontent.com:sub = repo:ORG/REPO:ref:refs/heads/main (e aud = sts.amazonaws.com).",
                                 arn=arn, evidence=st.get("Condition"))
                    elif re.search(r'"repo:\*|":\s*"\*"', cond):
                        self.add("IAM.GITHUB_OIDC_WILDCARD", "IAM", name, "HIGH", "Identidade e acesso",
                                 "Condição 'sub' do OIDC GitHub usa curinga amplo.",
                                 "Restringir 'sub' a organização/repositório/branch ou environment específicos.", arn=arn,
                                 evidence=st.get("Condition"))
                awsp = as_list((st.get("Principal") or {}).get("AWS")) if isinstance(st.get("Principal"), dict) else []
                ext = [p for p in awsp if isinstance(p, str) and re.search(r"\d{12}", p) and self.acct not in p]
                if ext and "sts:externalid" not in json.dumps(st.get("Condition") or {}).lower():
                    self.add("IAM.ROLE_XACCOUNT_NO_EXTID", "IAM", name, "LOW", "Identidade e acesso",
                             "Role assumível por outra(s) conta(s) sem sts:ExternalId (risco de confused deputy se for terceiro).",
                             "Se a conta externa for de terceiro, exigir sts:ExternalId; se for da sua organização, usar aws:PrincipalOrgID.",
                             arn=arn, evidence={"contas": ext})
            if path.startswith("/aws-service-role/") or name.startswith("AWSReservedSSO_"):
                continue
            attached = [a.get("PolicyArn") for a in r.get("AttachedManagedPolicies", [])]
            inline_admin = any(doc_is_admin(ip.get("PolicyDocument")) for ip in r.get("RolePolicyList", []))
            is_admin = bool(set(attached) & admin_arns) or inline_admin
            ext_trust = any(isinstance(st.get("Principal"), dict) and (st["Principal"].get("Federated") or
                            any(self.acct not in str(p) for p in as_list(st["Principal"].get("AWS"))))
                            for st in sts_ if st.get("Effect") == "Allow")
            if is_admin and ext_trust and name != "OrganizationAccountAccessRole":
                self.add("IAM.ROLE_ADMIN_EXTERNAL", "IAM", name, "MEDIUM", "Identidade e acesso",
                         "Role com privilégio de administrador assumível por conta externa ou identidade federada.",
                         "Confirmar necessidade; reduzir permissões; exigir MFA/ExternalId/condições de origem.", arn=arn)
            lu = (r.get("RoleLastUsed") or {}).get("LastUsedDate")
            created = days_since(r.get("CreateDate")) or 0
            last = days_since(lu)
            if created > 90 and (last is None or last > 180):
                self.add("IAM.ROLE_UNUSED", "IAM", name, "LOW", "Recursos ociosos",
                         f"Role sem uso há {'mais de 180' if last is None else last} dias.",
                         "Remover a role se não for mais necessária (reduz superfície de ataque).", arn=arn,
                         evidence={"ultimo_uso": lu})
        for c in d.get("server_certificates", []):
            left = days_until(c.get("Expiration"))
            if left is not None and left < 0:
                self.add("IAM.SERVER_CERT_EXPIRED", "IAM", c.get("ServerCertificateName"), "MEDIUM", "Recursos ociosos",
                         f"Certificado de servidor no IAM expirado há {-left} dias.",
                         "Excluir o certificado expirado e usar ACM para certificados.", arn=c.get("Arn"))
        if not oidc_github:
            pass

    # ------------------------------------------------------------------
    def c_ec2(self):
        managed = {}
        for region, d in self.each("ssm"):
            for m in d.get("managed_instances", []):
                managed[m.get("InstanceId")] = m
        protected = set()
        for region, d in self.each("backup"):
            protected |= {p.get("ResourceArn") for p in d.get("protected", [])}
        asg_instances = set()
        for region, d in self.each("app_misc"):
            for a in d.get("asgs", []):
                asg_instances |= set(a.get("InstanceIds", []))
        for region, d in self.each("ec2"):
            vols = {v["VolumeId"]: v for v in d.get("volumes", [])}
            recent_snap_vols = {s.get("VolumeId") for s in d.get("snapshots", []) if (days_since(s.get("StartTime")) or 999) <= 7}
            no_backup = []
            for i in d.get("instances", []):
                iid = i.get("InstanceId")
                state = (i.get("State") or {}).get("Name")
                name = next((t["Value"] for t in i.get("Tags", []) if t.get("Key") == "Name"), "")
                label = f"{iid} {('(' + name + ')') if name else ''}".strip()
                arn = f"arn:aws:ec2:{region}:{self.acct}:instance/{iid}"
                if state == "terminated":
                    continue
                if state == "running" and dig(i, "MetadataOptions.HttpTokens") == "optional" and \
                        dig(i, "MetadataOptions.HttpEndpoint") != "disabled":
                    self.add("EC2.IMDSV1", "EC2", label, "HIGH", "Configuração",
                             "Instância aceita IMDSv1 (HttpTokens=optional); credenciais da role podem ser roubadas via SSRF.",
                             "Exigir IMDSv2: aws ec2 modify-instance-metadata-options --http-tokens required "
                             "(testar aplicações/SDKs antigos antes).", region, arn)
                if i.get("PublicIpAddress") and state == "running":
                    sgs = [g["GroupId"] for g in i.get("SecurityGroups", [])]
                    opens = sorted({f"{gid}:{('todas' if p == 'ALL' else (str(fp) if fp == tp else f'{fp}-{tp}'))}"
                                    for gid in sgs for p, fp, tp in self.sg_world.get(gid, [])
                                    if str(p).lower() not in ("icmp", "icmpv6", "1", "58")})
                    imds1 = dig(i, "MetadataOptions.HttpTokens") == "optional"
                    self.expose("EC2 com IP público", label, region, i.get("PublicIpAddress"),
                                ("Portas abertas p/ internet: " + ", ".join(opens) if opens else "SGs sem porta aberta p/ 0.0.0.0/0")
                                + (" · IMDSv1 ativo" if imds1 else ""),
                                "Instância em execução com IP público: qualquer porta liberada nos SGs para 0.0.0.0/0 fica acessível da internet.",
                                "Remover o IP público (colocar atrás de ALB/NLB ou acessar via SSM Session Manager) e restringir os SGs à origem necessária.",
                                "SGs: " + ", ".join(sgs), "HIGH" if opens else "LOW")
                if state == "stopped":
                    m = re.search(r"\((\d{4}-\d{2}-\d{2})", i.get("StateTransitionReason") or "")
                    ds = days_since(m.group(1)) if m else None
                    if ds and ds > 30:
                        self.add("EC2.STOPPED_LONG", "EC2", label, "LOW", "Recursos ociosos",
                                 f"Instância parada há {ds} dias (EBS continua cobrando e AMI/SO ficam desatualizados).",
                                 "Criar AMI/snapshot se necessário e encerrar a instância.", region, arn)
                if state == "running" and iid not in managed:
                    self.add("EC2.NO_SSM", "EC2", label, "MEDIUM", "Vulnerabilidades (CVE)",
                             "Instância não gerenciada pelo SSM: sem inventário/patching centralizado e acesso dependente de SSH/RDP.",
                             "Instalar/registrar o SSM Agent com a role AmazonSSMManagedInstanceCore; usar Patch Manager e Session Manager.",
                             region, arn)
                elif iid in managed:
                    m = managed[iid]
                    osname = f"{m.get('PlatformName') or ''} {m.get('PlatformVersion') or ''}".strip()
                    os_status, os_eol = "verificar", None
                    for rx, eol, lbl in OS_EOL:
                        if re.search(rx, osname, re.I):
                            left = days_until(eol)
                            os_eol = eol
                            if left is not None and left < 0:
                                os_status = "sem suporte (EOL)"
                                self.add("EC2.OS_EOL", "EC2", label, "HIGH", "Versões e EOL",
                                         f"Sistema operacional {lbl} fora do suporte padrão desde {eol}: sem patches de segurança gratuitos.",
                                         "Migrar para versão suportada (ex.: Amazon Linux 2023, Ubuntu 24.04, Windows Server 2022/2025) "
                                         "ou contratar suporte estendido (ESM/ELS) enquanto migra.", region, arn)
                            elif left is not None and left < 180:
                                os_status = "EOL < 180 dias"
                                self.add("EC2.OS_EOL_SOON", "EC2", label, "MEDIUM", "Versões e EOL",
                                         f"{lbl} perde suporte em {eol} ({left} dias).", "Planejar migração do SO.", region, arn)
                            else:
                                os_status = "suportado"
                            break
                    self.ver("EC2", label, region, "Sistema operacional", osname, None, os_status, os_eol,
                             f"SSM Agent {m.get('AgentVersion')}" + ("" if m.get("IsLatestVersion") else " (agente desatualizado)"))
                if state == "running" and arn not in protected and iid not in asg_instances:
                    ivols = [b.get("Ebs", {}).get("VolumeId") for b in i.get("BlockDeviceMappings", [])]
                    if not any(v in recent_snap_vols for v in ivols):
                        no_backup.append((label, arn, {"volumes": ivols}))
            self.add_many("EC2.NO_BACKUP", "EC2", no_backup, "MEDIUM", "Disponibilidade e backup",
                          "Instância (fora de Auto Scaling) sem backup no AWS Backup e sem snapshot dos volumes nos últimos 7 dias.",
                          "Incluir em um plano do AWS Backup (ou DLM) com retenção adequada; ou tornar a instância descartável (ASG + IaC).",
                          region, label="instâncias")
            unenc = [(v["VolumeId"], None, {"size": v.get("Size")}) for v in vols.values() if not v.get("Encrypted")]
            self.add_many("EBS.UNENCRYPTED", "EBS", unenc, "MEDIUM", "Criptografia em repouso",
                          "Volume EBS sem criptografia.",
                          "Criar snapshot, copiar com criptografia (KMS) e recriar o volume; habilitar criptografia padrão do EBS.",
                          region, label="volumes")
            unatt = [(v["VolumeId"], None, {"size_gb": v.get("Size"), "criado": v.get("CreateTime")})
                     for v in vols.values() if v.get("State") == "available"]
            self.add_many("EBS.UNATTACHED", "EBS", unatt, "LOW", "Recursos ociosos",
                          "Volume EBS não anexado a nenhuma instância.",
                          "Criar snapshot (se necessário) e excluir o volume.", region, label="volumes")
            for sid in d.get("public_snapshots", []):
                self.add("EBS.SNAPSHOT_PUBLIC", "EBS", sid, "CRITICAL", "Exposição pública",
                         "Snapshot EBS público: qualquer conta AWS pode restaurar e ler os dados.",
                         "Remover a permissão pública (modify-snapshot-attribute) e habilitar Snapshot Block Public Access.",
                         region)
            old = [(s["SnapshotId"], None, {"dias": days_since(s.get("StartTime")), "volume": s.get("VolumeId")})
                   for s in d.get("snapshots", []) if (days_since(s.get("StartTime")) or 0) > 180
                   and "Created by CreateImage" not in (s.get("Description") or "")
                   and "AWS Backup" not in (s.get("Description") or "")]
            self.add_many("EBS.SNAPSHOT_OLD", "EBS", old, "LOW", "Recursos ociosos",
                          "Snapshot manual com mais de 180 dias (custo e retenção de dados possivelmente sensíveis).",
                          "Revisar retenção; excluir snapshots obsoletos ou mover para política do AWS Backup/DLM.",
                          region, label="snapshots")
            unenc_s = [(s["SnapshotId"], None, None) for s in d.get("snapshots", []) if not s.get("Encrypted")]
            self.add_many("EBS.SNAPSHOT_UNENCRYPTED", "EBS", unenc_s, "MEDIUM", "Criptografia em repouso",
                          "Snapshot EBS sem criptografia.", "Copiar com criptografia KMS e excluir o original.",
                          region, label="snapshots")
            used_amis = {i.get("ImageId") for i in d.get("instances", [])} | \
                        {lt.get("ImageId") for lt in d.get("launch_templates", [])}
            for im in d.get("images", []):
                if im.get("Public"):
                    self.add("EC2.AMI_PUBLIC", "EC2", im.get("ImageId"), "HIGH", "Exposição pública",
                             "AMI própria está pública.", "Tornar a AMI privada e habilitar Image Block Public Access.",
                             region, evidence={"nome": im.get("Name")})
            old_amis = [(im["ImageId"], None, {"nome": im.get("Name"), "dias": days_since(im.get("CreationDate"))})
                        for im in d.get("images", []) if (days_since(im.get("CreationDate")) or 0) > 365
                        and im["ImageId"] not in used_amis]
            self.add_many("EC2.AMI_OLD_UNUSED", "EC2", old_amis, "LOW", "Recursos ociosos",
                          "AMI com mais de 1 ano e não usada por instâncias/launch templates.",
                          "Desregistrar a AMI e excluir os snapshots associados.", region, label="AMIs")
            eips = [(a.get("PublicIp"), None, {"allocation": a.get("AllocationId")}) for a in d.get("addresses", [])
                    if not a.get("AssociationId")]
            self.add_many("EC2.EIP_UNUSED", "EC2", eips, "LOW", "Recursos ociosos",
                          "Elastic IP não associado (cobrança e risco de reuso indevido em DNS).",
                          "Liberar o Elastic IP e remover registros DNS que apontem para ele.", region, label="Elastic IPs")
            for lt in d.get("launch_templates", []):
                if lt.get("HttpTokens") in (None, "optional"):
                    self.add("EC2.LT_IMDSV1", "EC2", lt.get("Name"), "MEDIUM", "Configuração",
                             "Launch template (versão padrão) não exige IMDSv2; novas instâncias nascerão com IMDSv1.",
                             "Criar nova versão com MetadataOptions.HttpTokens=required e torná-la padrão.", region,
                             evidence={"id": lt.get("LaunchTemplateId")})
            if d.get("ebs_encryption_by_default") is False:
                has_res = bool(d.get("instances") or d.get("volumes"))
                self.add("EBS.DEFAULT_ENCRYPTION", "EBS", f"Criptografia padrão ({region})", "MEDIUM" if has_res else "LOW",
                         "Criptografia em repouso", "Criptografia padrão do EBS desabilitada na região.",
                         "aws ec2 enable-ebs-encryption-by-default --region " + region, region)
            if d.get("image_block_public_access") not in (None, "block-new-sharing"):
                self.add("EC2.AMI_BPA", "EC2", f"Image Block Public Access ({region})", "LOW", "Exposição pública",
                         "Bloqueio de compartilhamento público de AMIs não está habilitado.",
                         "aws ec2 enable-image-block-public-access --image-block-public-access-state block-new-sharing",
                         region)
            if d.get("snapshot_block_public_access") == "unblocked":
                self.add("EBS.SNAPSHOT_BPA", "EBS", f"Snapshot Block Public Access ({region})", "LOW", "Exposição pública",
                         "Bloqueio de acesso público a snapshots EBS não está habilitado.",
                         "aws ec2 enable-snapshot-block-public-access --state block-all-sharing", region)
            vpcs_with_flow = {f.get("ResourceId") for f in d.get("flow_logs", []) if f.get("FlowLogStatus") == "ACTIVE"}
            used_vpcs = {e.get("VpcId") for e in d.get("network_interfaces", []) if e.get("VpcId")}
            for v in d.get("vpcs", []):
                vid = v.get("VpcId")
                if vid not in vpcs_with_flow:
                    sev = "MEDIUM" if vid in used_vpcs else "LOW"
                    self.add("VPC.NO_FLOW_LOGS", "VPC", vid + (" (default)" if v.get("IsDefault") else ""), sev,
                             "Logs e monitoramento", "VPC sem VPC Flow Logs ativos (sem trilha de tráfego para investigação).",
                             "Habilitar Flow Logs (ao menos REJECT; idealmente ALL) para CloudWatch Logs ou S3.", region)
                if v.get("IsDefault") and vid not in used_vpcs:
                    self.add("VPC.DEFAULT_UNUSED", "VPC", vid + " (default)", "LOW", "Recursos ociosos",
                             "VPC padrão existe numa região sem recursos (superfície desnecessária).",
                             "Excluir a VPC padrão em regiões não utilizadas e bloquear regiões via SCP.", region)
            for vpn in d.get("vpn_connections", []):
                if vpn.get("State") != "available":
                    continue
                vid = vpn.get("VpnConnectionId")
                tel = vpn.get("VgwTelemetry", [])
                down = [t.get("OutsideIpAddress") for t in tel if t.get("Status") != "UP"]
                if down:
                    self.add("VPN.TUNNEL_DOWN", "VPN", vid, "MEDIUM", "Disponibilidade e backup",
                             f"{len(down)} de {len(tel)} túneis da VPN Site-to-Site estão DOWN (sem redundância).",
                             "Configurar os dois túneis no equipamento on-premises (BGP recomendado).", region,
                             evidence={"down": down})
                weak = set()
                for t in dig(vpn, "Options.TunnelOptions", []) or []:
                    for k in ("Phase1EncryptionAlgorithms", "Phase2EncryptionAlgorithms"):
                        for a in t.get(k, []) or []:
                            if a.get("Value") == "AES128":
                                weak.add("AES128")
                    for k in ("Phase1IntegrityAlgorithms", "Phase2IntegrityAlgorithms"):
                        for a in t.get(k, []) or []:
                            if a.get("Value") == "SHA1":
                                weak.add("SHA1")
                    for k in ("Phase1DHGroupNumbers", "Phase2DHGroupNumbers"):
                        for a in t.get(k, []) or []:
                            if a.get("Value") in (2, 5, 14, 22, 23, 24):
                                weak.add(f"DH{a.get('Value')}")
                    for a in t.get("IkeVersions", []) or []:
                        if a.get("Value") == "ikev1":
                            weak.add("IKEv1")
                if weak or not dig(vpn, "Options.TunnelOptions"):
                    self.add("VPN.WEAK_CRYPTO", "VPN", vid, "LOW", "Criptografia em trânsito",
                             "Túneis VPN aceitam algoritmos legados: " + (", ".join(sorted(weak)) or "padrão (permite IKEv1/SHA1/DH fracos)") + ".",
                             "Restringir a IKEv2, AES256-GCM, SHA2-384/512 e DH 20/21 (ECP) nas opções de túnel.", region)

    # ------------------------------------------------------------------
    def c_sg(self):
        for region, d in self.each("ec2"):
            unused = []
            for sg in d.get("security_groups", []):
                gid, gname = sg["GroupId"], sg.get("GroupName")
                label = f"{gid} ({gname})"
                attached = gid in self.sg_attached
                public = gid in self.sg_public_attached
                for proto, fp, tp in self.sg_world.get(gid, []):
                    if str(proto).lower() in ("icmp", "icmpv6", "1", "58"):
                        continue
                    if proto == "ALL" or (fp in (None, -1)):
                        sev = "CRITICAL" if attached else "MEDIUM"
                        self.add("SG.OPEN_ALL", "Security Group", label, sev, "Exposição pública",
                                 "Regra de entrada libera TODO o tráfego para 0.0.0.0/0 ou ::/0"
                                 + ("" if attached else " (SG não anexado — risco latente)") + ".",
                                 "Remover a regra; liberar apenas portas necessárias a partir de origens conhecidas (SG de origem, prefix list, VPN).",
                                 region, evidence={"anexado": attached})
                        continue
                    admin = [f"{p}/{ADMIN_PORTS[p]}" for p in ADMIN_PORTS if fp <= p <= tp]
                    data = [f"{p}/{DATA_PORTS[p]}" for p in DATA_PORTS if fp <= p <= tp]
                    if admin:
                        sev = ("CRITICAL" if public else "HIGH") if attached else "MEDIUM"
                        self.add("SG.OPEN_ADMIN", "Security Group", label, sev, "Exposição pública",
                                 f"Porta(s) administrativa(s) aberta(s) para a internet: {', '.join(admin)}"
                                 + ("" if attached else " (SG não anexado)") + ".",
                                 "Remover a regra; usar SSM Session Manager/EC2 Instance Connect Endpoint ou VPN.",
                                 region, evidence={"proto": proto, "de": fp, "ate": tp, "anexado": attached, "eni_publica": public})
                    if data:
                        sev = ("CRITICAL" if public else "HIGH") if attached else "MEDIUM"
                        self.add("SG.OPEN_DATA", "Security Group", label, sev, "Exposição pública",
                                 f"Porta(s) de banco/serviço sensível aberta(s) para a internet: {', '.join(data[:8])}.",
                                 "Restringir a origem ao SG da aplicação; bancos/caches nunca devem aceitar 0.0.0.0/0.",
                                 region, evidence={"proto": proto, "de": fp, "ate": tp, "anexado": attached})
                    if not admin and not data and not (fp in (80, 443) and tp in (80, 443)) and attached:
                        self.add("SG.OPEN_OTHER", "Security Group", label, "MEDIUM", "Exposição pública",
                                 f"Faixa {proto}/{fp}-{tp} aberta para a internet.",
                                 "Confirmar a necessidade; restringir origem/porta ou publicar via load balancer.",
                                 region, evidence={"proto": proto, "de": fp, "ate": tp})
                if gname == "default" and (sg.get("IpPermissions") or sg.get("IpPermissionsEgress")):
                    self.add("SG.DEFAULT_RULES", "Security Group", label, "MEDIUM" if attached else "LOW", "Configuração",
                             "Security group 'default' possui regras (CIS recomenda que não permita tráfego algum).",
                             "Remover todas as regras do SG default e criar SGs específicos.", region)
                if not attached and gname != "default":
                    unused.append((label, None, None))
            self.add_many("SG.UNUSED", "Security Group", unused, "LOW", "Recursos ociosos",
                          "Security group não associado a nenhuma interface de rede.",
                          "Excluir SGs não utilizados (verificar referências em outros SGs/IaC).", region,
                          threshold=15, label="security groups")

    # ------------------------------------------------------------------
    def c_ssm(self):
        for region, d in self.each("ssm"):
            if d.get("public_doc_sharing") == "Enable":
                self.add("SSM.PUBLIC_DOC_SHARING", "SSM", f"Compartilhamento público de documentos ({region})", "MEDIUM",
                         "Exposição pública", "Compartilhamento público de documentos SSM está permitido na região.",
                         "Bloquear: aws ssm update-service-setting --setting-id /ssm/documents/console/public-sharing-permission --setting-value Disable",
                         region)
            sus = [(p["Name"], None, {"tipo": p.get("Type")}) for p in d.get("parameters", [])
                   if p.get("Type") == "String" and SECRET_RE.search(p.get("Name", ""))]
            self.add_many("SSM.PARAM_PLAINTEXT", "SSM", sus, "MEDIUM", "Criptografia em repouso",
                          "Parâmetro do tipo String com nome que sugere segredo (não criptografado com KMS).",
                          "Recriar como SecureString (KMS) ou mover para Secrets Manager com rotação.", region, label="parâmetros")
            sevmap = {"CRITICAL": "HIGH", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFORMATIONAL": "LOW",
                      "UNSPECIFIED": "MEDIUM"}
            for pc in d.get("patch_compliance", []):
                if pc.get("Status") != "NON_COMPLIANT":
                    continue
                self.add("SSM.PATCH_NONCOMPLIANT", "EC2", pc.get("ResourceId"), sevmap.get(pc.get("OverallSeverity"), "MEDIUM"),
                         "Vulnerabilidades (CVE)",
                         f"Instância fora de conformidade de patches ({dig(pc, 'NonCompliantSummary.NonCompliantCount')} patches pendentes, severidade {pc.get('OverallSeverity')}).",
                         "Aplicar patches via SSM Patch Manager (maintenance window) e reavaliar.", region)

    # ------------------------------------------------------------------
    def c_s3(self):
        d = self.g("s3")
        acct_bpa = self.g("account").get("s3_account_public_access_block") or {}
        acct_full = all(acct_bpa.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        no_tls, no_ver, no_log, acl_on, no_bpa, no_lc = [], [], [], [], [], []
        for b in d.get("buckets", []):
            n, reg = b["Name"], b.get("Region", "global")
            arn = f"arn:aws:s3:::{n}"
            pol = b.get("Policy")
            if b.get("PolicyIsPublic") or public_allow(pol):
                sev = "HIGH" if b.get("Website") else "CRITICAL"
                self.add("S3.PUBLIC_POLICY", "S3", n, sev, "Exposição pública",
                         "Bucket com policy pública" + (" (configurado como site estático)" if b.get("Website") else "") + ".",
                         "Remover acesso público; para sites, servir via CloudFront com Origin Access Control e manter o bucket privado.",
                         reg, arn, {"statements_publicos": public_allow(pol)[:3]})
                self.expose("Bucket S3 público", n, reg, f"https://{n}.s3.amazonaws.com",
                            "Policy pública" + (" · site estático" if b.get("Website") else "") + " · sem autenticação",
                            "A bucket policy concede acesso a qualquer pessoa (Principal '*' sem condição restritiva).",
                            "Remover o statement público, habilitar Block Public Access e servir conteúdo público via CloudFront + OAC.",
                            "", "HIGH" if b.get("Website") else "CRITICAL")
            for g in b.get("AclGrants", []):
                gr = g.get("Grantee") or ""
                if "AllUsers" in gr or "AuthenticatedUsers" in gr:
                    sev = "CRITICAL" if g.get("Permission") in ("WRITE", "FULL_CONTROL", "WRITE_ACP") else "HIGH"
                    self.add("S3.PUBLIC_ACL", "S3", n, sev, "Exposição pública",
                             f"ACL concede {g.get('Permission')} para {gr.split('/')[-1]}.",
                             "Remover a ACL pública e definir Object Ownership = BucketOwnerEnforced (desativa ACLs).",
                             reg, arn)
            pab = b.get("PublicAccessBlock") or {}
            if not acct_full and not all(pab.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls",
                                                               "BlockPublicPolicy", "RestrictPublicBuckets")):
                no_bpa.append((n, arn, pab))
            if not denies_insecure_transport(pol):
                no_tls.append((n, arn, None))
            if not b.get("Encryption"):
                self.add("S3.NO_DEFAULT_ENCRYPTION", "S3", n, "LOW", "Criptografia em repouso",
                         "Bucket sem configuração de criptografia padrão retornada.",
                         "Definir SSE-S3 ou SSE-KMS (com bucket key) como padrão.", reg, arn)
            if b.get("Versioning") != "Enabled":
                no_ver.append((n, arn, None))
            elif not b.get("LifecycleRules"):
                no_lc.append((n, arn, None))
            if not b.get("Logging"):
                no_log.append((n, arn, None))
            if b.get("Ownership") not in ("BucketOwnerEnforced",):
                acl_on.append((n, arn, {"ownership": b.get("Ownership")}))
        self.add_many("S3.NO_BPA", "S3", no_bpa, "MEDIUM", "Exposição pública",
                      "Bucket sem Block Public Access completo (e a conta também não bloqueia tudo).",
                      "Habilitar as 4 opções de Block Public Access no bucket ou na conta.", label="buckets")
        self.add_many("S3.NO_TLS_ENFORCE", "S3", no_tls, "MEDIUM", "Criptografia em trânsito",
                      "Bucket policy não nega requisições sem TLS (aws:SecureTransport=false); acesso via HTTP é possível.",
                      "Adicionar statement Deny com Condition Bool aws:SecureTransport=false (e opcionalmente s3:TlsVersion < 1.2).",
                      label="buckets")
        self.add_many("S3.NO_VERSIONING", "S3", no_ver, "LOW", "Disponibilidade e backup",
                      "Versionamento desabilitado (sem proteção contra exclusão/sobrescrita/ransomware).",
                      "Habilitar versionamento + lifecycle para versões antigas; considerar Object Lock para dados críticos.",
                      label="buckets")
        self.add_many("S3.VERSIONING_NO_LIFECYCLE", "S3", no_lc, "LOW", "Recursos ociosos",
                      "Versionamento ativo sem regra de lifecycle (versões antigas acumulam indefinidamente).",
                      "Criar regra NoncurrentVersionExpiration e AbortIncompleteMultipartUpload.", label="buckets")
        self.add_many("S3.NO_ACCESS_LOGGING", "S3", no_log, "LOW", "Logs e monitoramento",
                      "Server access logging desabilitado.",
                      "Habilitar access logging (ou CloudTrail data events para buckets sensíveis).", label="buckets",
                      threshold=5)
        self.add_many("S3.ACLS_ENABLED", "S3", acl_on, "LOW", "Identidade e acesso",
                      "ACLs habilitadas (Object Ownership diferente de BucketOwnerEnforced).",
                      "Definir Object Ownership = BucketOwnerEnforced após migrar permissões para policies.", label="buckets",
                      threshold=5)

    # ------------------------------------------------------------------
    def tls_weak(self, pol):
        return bool(pol) and any(w in pol for w in WEAK_ELB_POLICY)

    def c_elb(self):
        for region, d in self.each("elb"):
            tgs = d.get("target_groups", [])
            tg_by_lb = defaultdict(list)
            for tg in tgs:
                for lb in tg.get("LoadBalancerArns", []):
                    tg_by_lb[lb].append(tg)
            unused_tg, empty_tg = [], []
            for tg in tgs:
                if not tg.get("LoadBalancerArns"):
                    unused_tg.append((tg.get("TargetGroupName"), tg.get("TargetGroupArn"), None))
                elif not tg.get("Targets"):
                    empty_tg.append((tg.get("TargetGroupName"), tg.get("TargetGroupArn"), None))
                elif all(t.get("State") == "unhealthy" for t in tg["Targets"]):
                    self.add("ELB.TG_ALL_UNHEALTHY", "ELB", tg.get("TargetGroupName"), "MEDIUM", "Disponibilidade e backup",
                             "Todos os alvos do target group estão unhealthy.",
                             "Verificar health check, SGs entre LB e alvos, e a aplicação.", region, tg.get("TargetGroupArn"))
            self.add_many("ELB.TG_NO_LB", "ELB", unused_tg, "LOW", "Recursos ociosos",
                          "Target group não associado a nenhum load balancer.", "Excluir o target group órfão.",
                          region, label="target groups")
            self.add_many("ELB.TG_EMPTY", "ELB", empty_tg, "LOW", "Recursos ociosos",
                          "Target group associado a LB mas sem alvos registrados.",
                          "Registrar alvos ou remover a regra/listener e o target group.", region, label="target groups")
            for lb in d.get("load_balancers", []):
                name, arn, typ = lb.get("LoadBalancerName"), lb.get("LoadBalancerArn"), lb.get("Type")
                public = lb.get("Scheme") == "internet-facing"
                label = f"{name} ({typ})"
                listeners = lb.get("Listeners", [])
                attrs = lb.get("Attributes", {})
                if public:
                    prot = []
                    if lb.get("WebACL"):
                        prot.append("WAF:" + lb["WebACL"])
                    http_open = [l for l in listeners if l.get("Protocol") == "HTTP" and not any(
                        a.get("Type") == "redirect" and dig(a, "RedirectConfig.Protocol") == "HTTPS"
                        for a in (l.get("DefaultActions") or []))]
                    weak = [l for l in listeners if self.tls_weak(l.get("SslPolicy"))]
                    probs = []
                    if typ == "application" and not lb.get("WebACL"):
                        probs.append("sem WAF")
                    if http_open:
                        probs.append("HTTP sem redirect p/ HTTPS")
                    if weak:
                        probs.append("TLS 1.0/1.1 aceito")
                    self.expose(f"Load balancer {typ}", name, region, lb.get("DNSName"),
                                (", ".join(prot) + " · " if prot else "") + (", ".join(probs) if probs else "WAF/TLS ok"),
                                "Load balancer com esquema internet-facing: os listeners abaixo recebem tráfego de qualquer origem permitida pelo SG.",
                                ("Corrigir: " + "; ".join(probs) + ". " if probs else "") +
                                "Manter apenas HTTPS com política TLS 1.2+ (ou PQ), WAF no ALB e SG restrito; se não precisa ser público, usar esquema internal.",
                                "listeners: " + ", ".join(f"{l.get('Protocol')}:{l.get('Port')}" for l in listeners),
                                "HIGH" if http_open or (typ == "application" and not lb.get("WebACL")) else "LOW")
                if not listeners:
                    self.add("ELB.NO_LISTENERS", "ELB", label, "LOW", "Recursos ociosos",
                             "Load balancer sem listeners.", "Excluir o load balancer se não for usado.", region, arn)
                elif typ in ("application", "network") and tg_by_lb.get(arn) is not None and \
                        all(not tg.get("Targets") for tg in tg_by_lb.get(arn, [])):
                    self.add("ELB.NO_TARGETS", "ELB", label, "LOW", "Recursos ociosos",
                             "Load balancer cujos target groups não têm nenhum alvo.",
                             "Remover o LB (e registros DNS) se não estiver em uso.", region, arn)
                elif typ in ("application", "network") and arn not in tg_by_lb:
                    self.add("ELB.NO_TG", "ELB", label, "LOW", "Recursos ociosos",
                             "Load balancer sem target groups associados.",
                             "Remover o LB se não estiver em uso.", region, arn)
                for li in listeners:
                    proto, port, pol = li.get("Protocol"), li.get("Port"), li.get("SslPolicy")
                    if proto == "HTTP":
                        acts = (li.get("DefaultActions") or []) + [a for r in li.get("Rules", []) for a in (r.get("Actions") or [])]
                        redirect = any(a.get("Type") == "redirect" and dig(a, "RedirectConfig.Protocol") == "HTTPS"
                                       for a in (li.get("DefaultActions") or []))
                        if not redirect:
                            self.add("ELB.HTTP_NO_REDIRECT", "ELB", label, "HIGH" if public else "MEDIUM",
                                     "Criptografia em trânsito",
                                     f"Listener HTTP:{port} serve tráfego sem redirecionar para HTTPS.",
                                     "Trocar a ação padrão por redirect HTTP→HTTPS (301) e servir somente em HTTPS.",
                                     region, arn)
                    if proto in ("HTTPS", "TLS"):
                        if self.tls_weak(pol):
                            self.add("ELB.WEAK_TLS", "ELB", label, "MEDIUM", "Criptografia em trânsito",
                                     f"Listener {proto}:{port} usa política {pol}, que aceita TLS 1.0/1.1.",
                                     f"Atualizar para ELBSecurityPolicy-TLS13-1-2-Res-2021-06 ou, com PQC, {PQ_ELB_RECOMMENDED}.",
                                     region, arn)
                        if pol and "PQ" not in pol:
                            self.add("ELB.NO_PQ_TLS", "ELB", label, "LOW", "Criptografia pós-quântica",
                                     f"Listener {proto}:{port} sem troca de chaves híbrida pós-quântica (ML-KEM). Tráfego capturado hoje pode ser decifrado no futuro ('harvest now, decrypt later').",
                                     f"Migrar para {PQ_ELB_RECOMMENDED} (ou variante FIPS-PQ). Clientes sem ML-KEM continuam funcionando com troca clássica.",
                                     region, arn, {"politica_atual": pol})
                if typ == "application":
                    if attrs.get("routing.http.drop_invalid_header_fields.enabled") == "false":
                        self.add("ELB.NO_DROP_INVALID_HEADERS", "ELB", label, "LOW", "Configuração",
                                 "ALB não descarta headers HTTP inválidos (mitigação de request smuggling).",
                                 "Habilitar routing.http.drop_invalid_header_fields.enabled=true.", region, arn)
                    if public and not lb.get("WebACL"):
                        self.add("ELB.NO_WAF", "ELB", label, "MEDIUM", "Exposição pública",
                                 "ALB exposto à internet sem AWS WAF associado.",
                                 "Associar Web ACL com AWS Managed Rules (Core, KnownBadInputs, IP reputation) e rate-based rule.",
                                 region, arn)
                if attrs.get("access_logs.s3.enabled") == "false":
                    self.add("ELB.NO_ACCESS_LOGS", "ELB", label, "LOW", "Logs e monitoramento",
                             "Access logs do load balancer desabilitados.", "Habilitar access logs (e connection logs no ALB) para S3.",
                             region, arn)
                if attrs.get("deletion_protection.enabled") == "false" and public:
                    self.add("ELB.NO_DELETION_PROTECTION", "ELB", label, "LOW", "Disponibilidade e backup",
                             "Proteção contra exclusão desabilitada em LB de produção/exposto.",
                             "Habilitar deletion_protection.enabled.", region, arn)
                if len(lb.get("AvailabilityZones", [])) < 2:
                    self.add("ELB.SINGLE_AZ", "ELB", label, "MEDIUM", "Disponibilidade e backup",
                             "Load balancer em uma única AZ.", "Habilitar ao menos 2 AZs (sub-redes em AZs diferentes).",
                             region, arn)
            for clb in d.get("classic", []):
                n = clb.get("LoadBalancerName")
                self.add("ELB.CLASSIC", "ELB", f"{n} (classic)", "MEDIUM", "Versões e EOL",
                         "Classic Load Balancer (geração anterior): sem políticas TLS modernas/PQC, sem WAF nativo.",
                         "Migrar para ALB/NLB (assistente de migração do console).", region)
                for ld in clb.get("ListenerDescriptions", []):
                    l = ld.get("Listener", {})
                    if l.get("Protocol") in ("HTTP", "TCP") and l.get("LoadBalancerPort") in (80, 8080):
                        self.add("ELB.CLASSIC_PLAINTEXT", "ELB", f"{n} (classic)", "MEDIUM", "Criptografia em trânsito",
                                 f"Listener {l.get('Protocol')}:{l.get('LoadBalancerPort')} sem criptografia.",
                                 "Migrar para ALB com redirect HTTPS.", region)
                if not clb.get("Instances"):
                    self.add("ELB.CLASSIC_EMPTY", "ELB", f"{n} (classic)", "LOW", "Recursos ociosos",
                             "Classic LB sem instâncias registradas.", "Excluir o load balancer.", region)
            for acl in d.get("web_acls", []):
                if not acl.get("Resources"):
                    self.add("WAF.UNUSED", "WAF", acl.get("Name"), "LOW", "Recursos ociosos",
                             "Web ACL regional não associada a nenhum recurso.",
                             "Associar ao recurso pretendido ou excluir.", region, acl.get("ARN"))

    # ------------------------------------------------------------------
    def c_acm(self):
        unused, pending = [], []
        for region, d in self.each("acm"):
            for c in d.get("certificates", []):
                dom, arn, st = c.get("DomainName"), c.get("CertificateArn"), c.get("Status")
                inuse = bool(c.get("InUseBy"))
                left = days_until(c.get("NotAfter"))
                if st == "EXPIRED" or (left is not None and left < 0):
                    if inuse:
                        self.add("ACM.EXPIRED_IN_USE", "ACM", dom, "HIGH", "Criptografia em trânsito",
                                 "Certificado EXPIRADO ainda associado a recursos.",
                                 "Emitir/importar novo certificado e trocar nos recursos; depois excluir o expirado.",
                                 region, arn, {"em_uso_por": c.get("InUseBy")})
                    else:
                        unused.append((f"{dom} (expirado)", arn, None))
                    continue
                if st == "ISSUED" and left is not None and left <= 30:
                    managed_ok = c.get("Type") == "AMAZON_ISSUED" and c.get("RenewalEligibility") == "ELIGIBLE"
                    if not managed_ok:
                        self.add("ACM.EXPIRING", "ACM", dom, "MEDIUM" if inuse else "LOW", "Criptografia em trânsito",
                                 f"Certificado expira em {left} dias e não será renovado automaticamente ({c.get('Type')}).",
                                 "Renovar/reimportar o certificado; para importados, automatizar a renovação.", region, arn)
                if st == "ISSUED" and not inuse:
                    unused.append((dom, arn, {"expira_em_dias": left}))
                if st in ("PENDING_VALIDATION", "FAILED", "VALIDATION_TIMED_OUT", "INACTIVE", "REVOKED"):
                    pending.append((f"{dom} ({st})", arn, None))
                if (c.get("KeyAlgorithm") or "").upper() in ("RSA-1024", "RSA_1024"):
                    self.add("ACM.WEAK_KEY", "ACM", dom, "HIGH", "Criptografia em trânsito",
                             "Certificado com chave RSA 1024 bits.", "Reemitir com RSA 2048+ ou ECDSA P-256/P-384.", region, arn)
            self.add_many("ACM.UNUSED", "ACM", unused, "LOW", "Recursos ociosos",
                          "Certificado não associado a nenhum recurso (ou expirado e esquecido).",
                          "Excluir certificados não utilizados.", region, label="certificados")
            self.add_many("ACM.PENDING", "ACM", pending, "LOW", "Recursos ociosos",
                          "Certificado em estado inválido (pendente, falho, revogado ou inativo).",
                          "Excluir ou concluir a validação DNS.", region, label="certificados")
            unused, pending = [], []

    # ------------------------------------------------------------------
    def c_cloudfront(self):
        d = self.g("cloudfront")
        for ds in d.get("distributions", []):
            did = ds["Id"]
            label = f"{did} ({(ds.get('Aliases') or [ds.get('DomainName')])[0]})"
            arn = ds.get("ARN")
            if not ds.get("Enabled"):
                self.add("CF.DISABLED", "CloudFront", label, "LOW", "Recursos ociosos",
                         "Distribuição desabilitada.", "Excluir se não for mais usada (e remover CNAMEs no DNS).", arn=arn)
                continue
            _beh = [ds.get("DefaultCacheBehavior", {})] + (ds.get("CacheBehaviors") or [])
            _probs = []
            if not ds.get("WebACLId"):
                _probs.append("sem WAF")
            if any(b.get("ViewerProtocolPolicy") == "allow-all" for b in _beh):
                _probs.append("aceita HTTP")
            if dig(ds, "ViewerCertificate.MinimumProtocolVersion") in WEAK_CF_MIN or dig(ds, "ViewerCertificate.CloudFrontDefaultCertificate"):
                _probs.append("TLS mínimo fraco")
            if any(dig(o, "CustomOriginConfig.OriginProtocolPolicy") == "http-only" for o in ds.get("Origins", [])):
                _probs.append("origem via HTTP")
            if any(o.get("S3OriginConfig") is not None and not o.get("OriginAccessControlId")
                   and not dig(o, "S3OriginConfig.OriginAccessIdentity") for o in ds.get("Origins", [])):
                _probs.append("origem S3 sem OAC")
            self.expose("CloudFront", label, "global", ds.get("DomainName"),
                        ("WAF ativo" if ds.get("WebACLId") else "") + (" · " if ds.get("WebACLId") and _probs else "")
                        + (", ".join(_probs) if _probs else ("" if ds.get("WebACLId") else "sem WAF")),
                        "Distribuição CloudFront é pública por definição (CDN na internet); entra na lista para avaliar as proteções da borda e da origem.",
                        ("Corrigir: " + "; ".join(_probs) + ". " if _probs else "") +
                        "Manter WAF com regras gerenciadas, redirect-to-https, TLSv1.2_2021+, origem em HTTPS e OAC para S3.",
                        "aliases: " + ", ".join(ds.get("Aliases") or []), "MEDIUM" if _probs else "INFO")
            behaviors = [ds.get("DefaultCacheBehavior", {})] + (ds.get("CacheBehaviors") or [])
            if any(b.get("ViewerProtocolPolicy") == "allow-all" for b in behaviors):
                self.add("CF.ALLOW_HTTP", "CloudFront", label, "MEDIUM", "Criptografia em trânsito",
                         "Comportamento aceita HTTP sem redirecionar (ViewerProtocolPolicy=allow-all).",
                         "Usar redirect-to-https (ou https-only) em todos os behaviors e habilitar HSTS via response headers policy.",
                         arn=arn)
            vc = ds.get("ViewerCertificate", {})
            if vc.get("CloudFrontDefaultCertificate"):
                self.add("CF.DEFAULT_CERT", "CloudFront", label, "LOW", "Criptografia em trânsito",
                         "Usa o certificado padrão *.cloudfront.net (TLS mínimo não pode ser elevado acima de TLSv1).",
                         "Usar domínio próprio com certificado ACM (us-east-1) e MinimumProtocolVersion TLSv1.2_2021 ou TLSv1.3_2025.",
                         arn=arn)
            elif vc.get("MinimumProtocolVersion") in WEAK_CF_MIN:
                self.add("CF.WEAK_TLS", "CloudFront", label, "MEDIUM", "Criptografia em trânsito",
                         f"TLS mínimo do viewer é {vc.get('MinimumProtocolVersion')}.",
                         "Elevar MinimumProtocolVersion para TLSv1.2_2021 (ou TLSv1.3_2025 se os clientes suportarem).", arn=arn)
            for o in ds.get("Origins", []):
                coc = o.get("CustomOriginConfig")
                if coc:
                    if coc.get("OriginProtocolPolicy") == "http-only":
                        is_s3web = "s3-website" in (o.get("DomainName") or "")
                        self.add("CF.ORIGIN_HTTP", "CloudFront", label, "MEDIUM", "Criptografia em trânsito",
                                 f"Origem {o.get('DomainName')} acessada apenas via HTTP (tráfego edge→origem em claro).",
                                 ("Trocar a origem S3 website por origem S3 REST com OAC (HTTPS)." if is_s3web else
                                  "Usar https-only até a origem, com certificado válido e TLS 1.2+."), arn=arn)
                    weak = [p for p in (dig(coc, "OriginSslProtocols.Items", []) or []) if p in ("SSLv3", "TLSv1", "TLSv1.1")]
                    if weak and coc.get("OriginProtocolPolicy") != "http-only":
                        self.add("CF.ORIGIN_WEAK_TLS", "CloudFront", label, "LOW", "Criptografia em trânsito",
                                 f"Protocolos legados permitidos para a origem {o.get('DomainName')}: {', '.join(weak)}.",
                                 "Permitir apenas TLSv1.2 para a origem.", arn=arn)
                elif o.get("S3OriginConfig") is not None:
                    oai = dig(o, "S3OriginConfig.OriginAccessIdentity")
                    if not o.get("OriginAccessControlId") and not oai:
                        self.add("CF.S3_NO_OAC", "CloudFront", label, "MEDIUM", "Exposição pública",
                                 f"Origem S3 {o.get('DomainName')} sem OAC/OAI — o bucket precisa ser público.",
                                 "Configurar Origin Access Control e bloquear acesso público ao bucket.", arn=arn)
                    elif oai and not o.get("OriginAccessControlId"):
                        self.add("CF.S3_OAI_LEGACY", "CloudFront", label, "LOW", "Configuração",
                                 "Origem S3 usa OAI (legado); OAC suporta SSE-KMS e todas as regiões.",
                                 "Migrar de OAI para Origin Access Control.", arn=arn)
            if not ds.get("WebACLId"):
                self.add("CF.NO_WAF", "CloudFront", label, "MEDIUM", "Exposição pública",
                         "Distribuição sem AWS WAF.", "Associar Web ACL (escopo CLOUDFRONT) com regras gerenciadas e rate limit.",
                         arn=arn)
            if not ds.get("Logging"):
                self.add("CF.NO_LOGGING", "CloudFront", label, "LOW", "Logs e monitoramento",
                         "Logs de acesso da distribuição desabilitados.", "Habilitar standard logging (v2) ou real-time logs.",
                         arn=arn)
            if not dig(ds, "DefaultCacheBehavior.ResponseHeadersPolicyId"):
                self.add("CF.NO_SECURITY_HEADERS", "CloudFront", label, "LOW", "Configuração",
                         "Sem response headers policy (HSTS, X-Content-Type-Options, X-Frame-Options, CSP).",
                         "Associar a policy gerenciada 'SecurityHeadersPolicy' ou uma customizada.", arn=arn)
        for acl in d.get("cloudfront_web_acls", []):
            used = {ds.get("WebACLId") for ds in d.get("distributions", [])}
            if acl.get("ARN") not in used and acl.get("Id") not in used:
                self.add("WAF.CF_UNUSED", "WAF", acl.get("Name"), "LOW", "Recursos ociosos",
                         "Web ACL (CloudFront) não associada a nenhuma distribuição.", "Associar ou excluir.", arn=acl.get("ARN"))

    # ------------------------------------------------------------------
    def c_route53(self):
        d = self.g("route53")
        buckets = {b["Name"] for b in self.g("s3").get("buckets", [])}
        cf_domains = {(x.get("DomainName") or "").rstrip(".").lower() for x in self.g("cloudfront").get("distributions", [])}
        lb_dns = set()
        for region, e in self.each("elb"):
            lb_dns |= {(lb.get("DNSName") or "").lower() for lb in e.get("load_balancers", [])}
            lb_dns |= {(lb.get("DNSName") or "").lower() for lb in e.get("classic", [])}
        eb_cnames = set()
        for region, a in self.each("app_misc"):
            for env in a.get("beanstalk", []):
                eb_cnames.add((env.get("EnvironmentName") or "").lower())
        takeover_3p = ("azurewebsites.net", "cloudapp.net", "herokuapp.com", "github.io", "netlify.app",
                       "trafficmanager.net", "blob.core.windows.net", "pages.dev", "surge.sh", "fastly.net",
                       "shopify.com", "zendesk.com", "readme.io", "ghost.io", "bitbucket.io")
        for z in d.get("zones", []):
            name = z["Name"].rstrip(".")
            if not z.get("Private"):
                if z.get("DNSSEC") != "SIGNING":
                    self.add("R53.NO_DNSSEC", "Route 53", name, "LOW", "Configuração",
                             "Zona pública sem DNSSEC (sem proteção contra spoofing/cache poisoning).",
                             "Habilitar DNSSEC signing (KSK em KMS us-east-1) e publicar DS no registrador.")
                if not z.get("QueryLogging"):
                    self.add("R53.NO_QUERY_LOG", "Route 53", name, "LOW", "Logs e monitoramento",
                             "Zona pública sem query logging.", "Habilitar query logging para CloudWatch Logs (us-east-1).")
            types = {r["Type"] for r in z.get("Records", [])}
            if types and types <= {"NS", "SOA"}:
                self.add("R53.EMPTY_ZONE", "Route 53", name, "LOW", "Recursos ociosos",
                         "Hosted zone apenas com NS/SOA (sem registros úteis).",
                         "Excluir a zona se não for usada (custo e confusão de delegação).")
            for r in z.get("Records", []):
                targets = [v.lower().rstrip(".") for v in r.get("Values", [])] + \
                          ([r["Alias"].lower().rstrip(".")] if r.get("Alias") else [])
                for t in targets:
                    rn = r["Name"].rstrip(".")
                    m = re.match(r"^(.+?)\.s3(-website)?[.-]([a-z0-9-]+\.)?amazonaws\.com$", t)
                    if r["Type"] == "CNAME" and m and m.group(1) not in buckets:
                        self.add("R53.DANGLING_S3", "Route 53", rn, "HIGH", "Exposição pública",
                                 f"CNAME aponta para bucket S3 '{m.group(1)}' que não existe nesta conta — risco de subdomain takeover.",
                                 "Remover o registro ou recriar o bucket com esse nome nesta conta.", evidence={"alvo": t})
                    if t.endswith(".elasticbeanstalk.com") and t.split(".")[0] not in eb_cnames:
                        self.add("R53.DANGLING_EB", "Route 53", rn, "HIGH", "Exposição pública",
                                 "Registro aponta para Elastic Beanstalk inexistente nesta conta — risco de takeover.",
                                 "Remover o registro DNS.", evidence={"alvo": t})
                    if t.endswith(".cloudfront.net") and t not in cf_domains:
                        self.add("R53.DANGLING_CF", "Route 53", rn, "MEDIUM", "Exposição pública",
                                 "Registro aponta para distribuição CloudFront que não está nesta conta (removida ou de outra conta).",
                                 "Confirmar o dono da distribuição; remover se órfão.", evidence={"alvo": t})
                    if (t.endswith(".elb.amazonaws.com") or ".elb." in t) and t not in lb_dns and \
                            not any(t.endswith(x) for x in lb_dns if x):
                        clean = re.sub(r"^dualstack\.", "", t)
                        if clean not in lb_dns:
                            self.add("R53.DANGLING_ELB", "Route 53", rn, "MEDIUM", "Exposição pública",
                                     "Registro aponta para load balancer que não existe nesta conta.",
                                     "Confirmar se o LB é de outra conta; remover se órfão.", evidence={"alvo": t})
                    if r["Type"] == "CNAME" and any(t.endswith(x) for x in takeover_3p):
                        self.add("R53.THIRD_PARTY_CNAME", "Route 53", rn, "LOW", "Exposição pública",
                                 f"CNAME para serviço de terceiro ({t}) — validar que o recurso ainda existe (takeover).",
                                 "Revisar periodicamente CNAMEs para SaaS e remover os órfãos.", evidence={"alvo": t})
        for dm in d.get("domains", []):
            n = dm.get("DomainName")
            if dm.get("AutoRenew") is False:
                self.add("R53.DOMAIN_NO_AUTORENEW", "Route 53", n, "MEDIUM", "Disponibilidade e backup",
                         "Domínio registrado sem renovação automática.", "Habilitar auto-renew.")
            if dm.get("TransferLock") is False:
                self.add("R53.DOMAIN_NO_LOCK", "Route 53", n, "MEDIUM", "Configuração",
                         "Domínio sem bloqueio de transferência (domain hijacking).", "Habilitar transfer lock.")
            left = days_until(dm.get("Expiry"))
            if left is not None and left < 30:
                self.add("R53.DOMAIN_EXPIRING", "Route 53", n, "HIGH", "Disponibilidade e backup",
                         f"Domínio expira em {left} dias.", "Renovar imediatamente.")

    # ------------------------------------------------------------------
    @staticmethod
    def rds_service(engine):
        e = (engine or "").lower()
        if e.startswith("docdb"):
            return "DocumentDB"
        if e.startswith("neptune"):
            return "Neptune"
        if e.startswith("aurora"):
            return "RDS (Aurora)"
        return "RDS"

    @staticmethod
    def rds_major(engine, ver):
        parts = re.findall(r"\d+", ver or "")
        if (engine or "").startswith(("mysql", "mariadb", "aurora-mysql")) and len(parts) >= 2:
            return f"{parts[0]}.{parts[1]}"
        return parts[0] if parts else ver

    def rds_tls_param(self, engine, params):
        e = (engine or "").lower()
        if not params:
            return None
        if "postgres" in e or "sqlserver" in e:
            v = params.get("rds.force_ssl")
            return None if v is None else v in ("1", "true")
        if "mysql" in e or "mariadb" in e:
            v = params.get("require_secure_transport")
            return None if v is None else str(v).upper() in ("1", "ON", "TRUE")
        if e.startswith("docdb"):
            v = params.get("tls")
            return None if v is None else v != "disabled"
        return None

    def rds_version_checks(self, d, region, engine, ver, label, arn, svc):
        ev = (d.get("engine_versions") or {}).get(f"{engine}|{ver}") or {}
        targets = ev.get("ValidUpgradeTarget", [])
        minors = [t["EngineVersion"] for t in targets if not t.get("IsMajorVersionUpgrade")]
        majors = [t["EngineVersion"] for t in targets if t.get("IsMajorVersionUpgrade")]
        latest_minor = vmax(minors)
        status = "ok"
        major = self.rds_major(engine, ver)
        eol = None
        for mv in (d.get("major_engine_lifecycles") or {}).get(engine, []):
            if str(mv.get("MajorEngineVersion")) == str(major):
                for lc in mv.get("SupportedEngineLifecycles", []):
                    name = (lc.get("LifecycleSupportName") or "").lower()
                    start, end = parse_dt(lc.get("LifecycleSupportStartDate")), parse_dt(lc.get("LifecycleSupportEndDate"))
                    if "standard" in name and end:
                        eol = end.date().isoformat()
                        if end < NOW:
                            status = "suporte estendido/encerrado"
                        elif (end - NOW).days < 180:
                            status = "fim do suporte padrão < 180 dias"
                    if "extended" in name and start and end and start <= NOW <= end:
                        status = "suporte estendido (pago)"
        if ev.get("Status") == "deprecated":
            status = "deprecada"
            self.add("RDS.ENGINE_DEPRECATED", svc, label, "HIGH", "Versões e EOL",
                     f"Versão de engine {engine} {ver} está DEPRECADA pela AWS.",
                     f"Planejar upgrade (minor: {latest_minor or '-'}; major: {vmax(majors) or '-'}) testando em staging.",
                     region, arn)
        elif "estendido" in status or "encerrado" in status:
            self.add("RDS.EXTENDED_SUPPORT", svc, label, "MEDIUM", "Versões e EOL",
                     f"Major {engine} {major} fora do suporte padrão (fim: {eol}); custo de Extended Support e dependência de patches da AWS.",
                     f"Planejar upgrade de major para {vmax(majors) or 'versão suportada'}.", region, arn)
        elif status.startswith("fim do suporte"):
            self.add("RDS.EOL_SOON", svc, label, "LOW", "Versões e EOL",
                     f"Suporte padrão do {engine} {major} termina em {eol}.", "Agendar upgrade de major.", region, arn)
        if latest_minor and vkey(latest_minor) > vkey(ver):
            self.add("RDS.MINOR_OUTDATED", svc, label, "LOW", "Versões e EOL",
                     f"Minor version {ver} desatualizada (disponível: {latest_minor}); minors trazem correções de segurança.",
                     "Aplicar o upgrade de minor na janela de manutenção (ou habilitar AutoMinorVersionUpgrade).", region, arn)
            if status == "ok":
                status = "minor desatualizada"
        self.ver(svc, label, region, engine, ver, latest_minor or vmax(majors), status, eol,
                 ("major disponível: " + vmax(majors)) if majors else None)

    def c_rds(self):
        for region, d in self.each("rds"):
            pg = d.get("parameter_groups") or {}
            cpg = d.get("cluster_parameter_groups") or {}
            snaps_old = []
            clusters = {c.get("DBClusterIdentifier"): c for c in d.get("clusters", [])}
            for c in d.get("clusters", []):
                cid, arn, eng = c.get("DBClusterIdentifier"), c.get("DBClusterArn"), c.get("Engine")
                svc = self.rds_service(eng)
                label = f"{cid} (cluster)"
                if not c.get("StorageEncrypted"):
                    self.add("RDS.CLUSTER_UNENCRYPTED", svc, label, "HIGH", "Criptografia em repouso",
                             "Cluster sem criptografia de armazenamento.",
                             "Restaurar a partir de snapshot copiado com criptografia KMS (não é possível ativar in-place).",
                             region, arn)
                br = c.get("BackupRetentionPeriod") or 0
                if br < 7:
                    self.add("RDS.CLUSTER_BACKUP_LOW", svc, label, "HIGH" if br <= 1 else "MEDIUM", "Disponibilidade e backup",
                             f"Retenção de backup automático de {br} dia(s).",
                             "Aumentar BackupRetentionPeriod para 7–35 dias e/ou usar AWS Backup com cópia cross-region.",
                             region, arn)
                if not c.get("DeletionProtection"):
                    self.add("RDS.CLUSTER_NO_DELETION_PROTECTION", svc, label, "LOW", "Disponibilidade e backup",
                             "Deletion protection desabilitado.", "Habilitar DeletionProtection.", region, arn)
                members = c.get("DBClusterMembers", [])
                if c.get("EngineMode") != "serverless" and len(members) < 2:
                    self.add("RDS.CLUSTER_SINGLE_INSTANCE", svc, label, "MEDIUM", "Disponibilidade e backup",
                             "Cluster com apenas 1 instância: sem failover para outra AZ.",
                             "Adicionar réplica em outra AZ (failover automático em ~30s).", region, arn)
                tls = self.rds_tls_param(eng, cpg.get(c.get("DBClusterParameterGroup")))
                if tls is False:
                    self.add("RDS.CLUSTER_TLS_NOT_ENFORCED", svc, label, "HIGH" if svc == "DocumentDB" else "MEDIUM",
                             "Criptografia em trânsito",
                             "Parameter group do cluster não exige TLS nas conexões (" + (
                                 "tls=disabled" if svc == "DocumentDB" else "require_secure_transport/rds.force_ssl desligado") + ").",
                             "Habilitar o parâmetro de TLS obrigatório no cluster parameter group e reiniciar em janela.",
                             region, arn)
                if svc == "DocumentDB":
                    if (cpg.get(c.get("DBClusterParameterGroup")) or {}).get("audit_logs") in (None, "disabled") or \
                            "audit" not in (c.get("EnabledCloudwatchLogsExports") or []):
                        self.add("DOCDB.NO_AUDIT", svc, label, "LOW", "Logs e monitoramento",
                                 "Audit logs do DocumentDB não habilitados/exportados.",
                                 "audit_logs=enabled no cluster parameter group e exportar 'audit' para CloudWatch.", region, arn)
                elif not c.get("EnabledCloudwatchLogsExports"):
                    self.add("RDS.CLUSTER_NO_LOG_EXPORT", svc, label, "LOW", "Logs e monitoramento",
                             "Nenhum log exportado para o CloudWatch Logs.",
                             "Exportar logs de auditoria/erro (ex.: audit, error, postgresql).", region, arn)
                if c.get("PubliclyAccessible"):
                    self.add("RDS.CLUSTER_PUBLIC", svc, label, "HIGH", "Exposição pública",
                             "Cluster marcado como publicamente acessível.", "Desabilitar acesso público.", region, arn)
                self.rds_version_checks(d, region, eng, c.get("EngineVersion"), label, arn, svc)
            for i in d.get("instances", []):
                iid, arn, eng = i.get("DBInstanceIdentifier"), i.get("DBInstanceArn"), i.get("Engine")
                svc = self.rds_service(eng)
                in_cluster = bool(i.get("DBClusterIdentifier"))
                sgs = [g.get("VpcSecurityGroupId") for g in i.get("VpcSecurityGroups", [])]
                port = dig(i, "Endpoint.Port")
                if i.get("PubliclyAccessible"):
                    open_hits = self.sg_open_ports(sgs, [port] if port else [])
                    self.add("RDS.PUBLIC", svc, iid, "CRITICAL" if open_hits else "HIGH", "Exposição pública",
                             "Instância de banco publicamente acessível" +
                             (f" e com SG aberto para a internet na porta {port}." if open_hits else "."),
                             "Desabilitar PubliclyAccessible, mover para sub-redes privadas e restringir o SG ao SG da aplicação.",
                             region, arn, {"sg_abertos": open_hits})
                    self.expose(f"Banco {eng}", iid, region, dig(i, "Endpoint.Address"),
                                (f"SG aberto p/ internet na porta {port}" if open_hits else "SG restrito (mas IP público)")
                                + ("" if i.get("StorageEncrypted") else " · sem criptografia"),
                                "Instância de banco com PubliclyAccessible=true: recebe IP público e resolve para ele fora da VPC.",
                                "Desabilitar PubliclyAccessible, usar sub-redes privadas e liberar a porta apenas para o SG da aplicação.",
                                "PubliclyAccessible=true", "CRITICAL" if open_hits else "HIGH")
                if i.get("DBInstanceStatus") == "stopped":
                    self.add("RDS.STOPPED", svc, iid, "LOW", "Recursos ociosos",
                             "Instância parada (reinicia sozinha após 7 dias; storage continua cobrando).",
                             "Tirar snapshot final e excluir, se não for mais usada.", region, arn)
                ca = i.get("CACertificateIdentifier")
                valid = dig(i, "CertificateDetails.ValidTill")
                left = days_until(valid)
                if ca in ("rds-ca-2015", "rds-ca-2019") or (left is not None and left < 90):
                    self.add("RDS.CA_EXPIRING", svc, iid, "HIGH" if (left is not None and left < 30) or ca in ("rds-ca-2015", "rds-ca-2019") else "MEDIUM",
                             "Criptografia em trânsito",
                             f"Certificado CA do servidor ({ca}) expira/expirou ({valid}); clientes com verificação TLS vão falhar.",
                             "Rotacionar para rds-ca-rsa2048-g1 (ou rds-ca-ecc384-g1) e atualizar o bundle de CA nos clientes.",
                             region, arn)
                if not i.get("AutoMinorVersionUpgrade"):
                    self.add("RDS.NO_AUTO_MINOR", svc, iid, "LOW", "Versões e EOL",
                             "Auto minor version upgrade desabilitado (patches de segurança não são aplicados automaticamente).",
                             "Habilitar AutoMinorVersionUpgrade ou ter processo de patching documentado.", region, arn)
                if in_cluster:
                    continue
                if not i.get("StorageEncrypted"):
                    self.add("RDS.UNENCRYPTED", svc, iid, "HIGH", "Criptografia em repouso",
                             "Instância sem criptografia de armazenamento.",
                             "Copiar snapshot com criptografia KMS e restaurar (não é possível ativar in-place).", region, arn)
                br = i.get("BackupRetentionPeriod") or 0
                if br < 7:
                    self.add("RDS.BACKUP_LOW", svc, iid, "HIGH" if br == 0 else "MEDIUM", "Disponibilidade e backup",
                             "Backups automáticos desabilitados." if br == 0 else f"Retenção de backup de {br} dia(s).",
                             "Definir BackupRetentionPeriod >= 7 dias; considerar AWS Backup com cópia cross-region/cross-account.",
                             region, arn)
                if not i.get("MultiAZ"):
                    self.add("RDS.SINGLE_AZ", svc, iid, "MEDIUM", "Disponibilidade e backup",
                             "Instância Single-AZ (sem standby para failover).",
                             "Habilitar Multi-AZ (instância ou cluster Multi-AZ com 2 standbys legíveis) para produção.",
                             region, arn)
                if not i.get("DeletionProtection"):
                    self.add("RDS.NO_DELETION_PROTECTION", svc, iid, "LOW", "Disponibilidade e backup",
                             "Deletion protection desabilitado.", "Habilitar DeletionProtection.", region, arn)
                if not i.get("EnabledCloudwatchLogsExports"):
                    self.add("RDS.NO_LOG_EXPORT", svc, iid, "LOW", "Logs e monitoramento",
                             "Nenhum log exportado para CloudWatch Logs.", "Exportar logs (error, audit, general/slowquery conforme engine).",
                             region, arn)
                params = {}
                for g in i.get("DBParameterGroups", []):
                    params.update(pg.get(g.get("DBParameterGroupName")) or {})
                tls = self.rds_tls_param(eng, params)
                if tls is False:
                    self.add("RDS.TLS_NOT_ENFORCED", svc, iid, "MEDIUM", "Criptografia em trânsito",
                             "Banco aceita conexões sem TLS (rds.force_ssl / require_secure_transport desligado).",
                             "Ativar o parâmetro em um parameter group customizado e reiniciar na janela de manutenção.",
                             region, arn)
                self.rds_version_checks(d, region, eng, i.get("EngineVersion"), iid, arn, svc)
            for s in d.get("snapshots", []) + d.get("cluster_snapshots", []):
                sid = s.get("DBSnapshotIdentifier") or s.get("DBClusterSnapshotIdentifier")
                sarn = s.get("DBSnapshotArn") or s.get("DBClusterSnapshotArn")
                svc = self.rds_service(s.get("Engine"))
                shared = s.get("RestoreShared") or []
                if "all" in shared:
                    self.add("RDS.SNAPSHOT_PUBLIC", svc, sid, "CRITICAL", "Exposição pública",
                             "Snapshot de banco PÚBLICO: qualquer conta AWS pode restaurar.",
                             "Remover 'all' do atributo restore imediatamente; investigar acessos.", region, sarn)
                elif shared:
                    self.add("RDS.SNAPSHOT_SHARED", svc, sid, "LOW", "Identidade e acesso",
                             f"Snapshot compartilhado com {len(shared)} conta(s) externa(s).",
                             "Confirmar que as contas são confiáveis e que o compartilhamento ainda é necessário.",
                             region, sarn, {"contas": shared})
                enc = s.get("Encrypted", s.get("StorageEncrypted"))
                if enc is False:
                    self.add("RDS.SNAPSHOT_UNENCRYPTED", svc, sid, "MEDIUM", "Criptografia em repouso",
                             "Snapshot manual sem criptografia.", "Copiar com criptografia e excluir o original.", region, sarn)
                age = days_since(s.get("SnapshotCreateTime"))
                if age and age > 180:
                    snaps_old.append((sid, sarn, {"dias": age, "origem": s.get("DBInstanceIdentifier") or s.get("DBClusterIdentifier")}))
            self.add_many("RDS.SNAPSHOT_OLD", "RDS", snaps_old, "LOW", "Recursos ociosos",
                          "Snapshot manual de banco com mais de 180 dias.",
                          "Revisar política de retenção; excluir snapshots obsoletos (ou arquivar no S3 via export).",
                          region, label="snapshots")
            for p in d.get("proxies", []):
                if not p.get("RequireTLS"):
                    self.add("RDS.PROXY_NO_TLS", "RDS", p.get("DBProxyName"), "MEDIUM", "Criptografia em trânsito",
                             "RDS Proxy não exige TLS.", "Habilitar RequireTLS no proxy.", region)
            for pm in d.get("pending_maintenance", []):
                for det in pm.get("PendingMaintenanceActionDetails", []):
                    act = det.get("Action")
                    sev = "MEDIUM" if act in ("system-update", "os-upgrade", "db-upgrade") else "LOW"
                    self.add("RDS.PENDING_MAINTENANCE", "RDS", short_arn(pm.get("ResourceIdentifier")), sev,
                             "Versões e EOL", f"Manutenção pendente '{act}': {det.get('Description') or ''}".strip(),
                             "Aplicar na próxima janela (apply-pending-maintenance-action) — normalmente inclui patches de segurança.",
                             region, pm.get("ResourceIdentifier"),
                             {"forcada_em": det.get("ForcedApplyDate"), "auto_aplicar_apos": det.get("AutoAppliedAfterDate")})

    # ------------------------------------------------------------------
    def c_elasticache(self):
        sevmap = {"critical": "HIGH", "important": "MEDIUM", "medium": "LOW", "low": "LOW"}
        for region, d in self.each("elasticache"):
            latest = d.get("engine_versions") or {}
            for rg in d.get("replication_groups", []):
                rid, arn = rg.get("ReplicationGroupId"), rg.get("ARN")
                eng = rg.get("Engine") or "redis"
                if not rg.get("TransitEncryptionEnabled"):
                    self.add("EC.NO_TRANSIT_ENC", "ElastiCache", rid, "MEDIUM", "Criptografia em trânsito",
                             "Criptografia em trânsito (TLS) desabilitada.",
                             "Habilitar TransitEncryption (modo preferred → required) e ajustar clientes para TLS.", region, arn)
                if not rg.get("AtRestEncryptionEnabled"):
                    self.add("EC.NO_REST_ENC", "ElastiCache", rid, "MEDIUM", "Criptografia em repouso",
                             "Criptografia em repouso desabilitada.", "Recriar o cluster com criptografia em repouso (KMS).",
                             region, arn)
                if not rg.get("AuthTokenEnabled") and not rg.get("UserGroupIds"):
                    self.add("EC.NO_AUTH", "ElastiCache", rid, "MEDIUM", "Identidade e acesso",
                             "Sem AUTH token nem RBAC (user groups): qualquer host com acesso de rede lê/escreve.",
                             "Habilitar RBAC (user groups) ou AUTH token (requer TLS).", region, arn)
                if rg.get("AutomaticFailover") != "enabled" or rg.get("MultiAZ") != "enabled":
                    self.add("EC.NO_FAILOVER", "ElastiCache", rid, "MEDIUM", "Disponibilidade e backup",
                             f"Failover automático/Multi-AZ desabilitado (AutomaticFailover={rg.get('AutomaticFailover')}, MultiAZ={rg.get('MultiAZ')}).",
                             "Adicionar réplica em outra AZ e habilitar Multi-AZ com failover automático.", region, arn)
                if (rg.get("SnapshotRetentionLimit") or 0) == 0:
                    self.add("EC.NO_BACKUP", "ElastiCache", rid, "LOW", "Disponibilidade e backup",
                             "Backups automáticos desabilitados (SnapshotRetentionLimit=0).",
                             "Definir SnapshotRetentionLimit >= 1 (se os dados não forem descartáveis).", region, arn)
            seen = set()
            for c in d.get("clusters", []):
                eng, ver = c.get("Engine"), c.get("EngineVersion")
                label = c.get("ReplicationGroupId") or c.get("CacheClusterId")
                if label in seen:
                    continue
                seen.add(label)
                avail = latest.get(eng) or []
                same_major = [v for v in avail if v.split(".")[0] == (ver or "").split(".")[0]]
                lat = vmax(avail)
                status = "ok"
                if ver and same_major and vkey(vmax(same_major)) > vkey(ver):
                    status = "minor desatualizada"
                    self.add("EC.VERSION_OUTDATED", "ElastiCache", label, "LOW", "Versões e EOL",
                             f"{eng} {ver} desatualizado (mais recente na mesma major: {vmax(same_major)}).",
                             "Atualizar a versão do engine na janela de manutenção.", region)
                if eng == "redis" and ver and int((re.findall(r"\d+", ver) or ["99"])[0]) < 6:
                    status = "fim do suporte padrão"
                    self.add("EC.REDIS_LEGACY", "ElastiCache", label, "MEDIUM", "Versões e EOL",
                             f"Redis OSS {ver}: versões 4.x/5.x tiveram fim do suporte padrão anunciado pela AWS (sem RBAC; Extended Support pago).",
                             "Atualizar para Valkey 8+/Redis OSS 7.x (migração in-place suportada para Valkey).", region)
                self.ver("ElastiCache", label, region, eng, ver, lat, status)
                if not c.get("ReplicationGroupId"):
                    if eng == "memcached" and not c.get("TransitEncryptionEnabled"):
                        self.add("EC.MEMCACHED_NO_TLS", "ElastiCache", label, "MEDIUM", "Criptografia em trânsito",
                                 "Memcached sem criptografia em trânsito.", "Recriar com TransitEncryptionEnabled (1.6.12+).", region)
                    if (c.get("NumCacheNodes") or 1) < 2:
                        self.add("EC.SINGLE_NODE", "ElastiCache", label, "LOW", "Disponibilidade e backup",
                                 "Cluster com um único nó.", "Usar replication group com réplica Multi-AZ.", region)
            for s in d.get("serverless", []):
                self.ver("ElastiCache", s.get("ServerlessCacheName"), region, s.get("Engine"), s.get("FullEngineVersion"),
                         None, "gerenciado (serverless)")
            old = [(s.get("SnapshotName"), None, {"dias": days_since(s.get("CreateTime"))}) for s in d.get("snapshots", [])
                   if (days_since(s.get("CreateTime")) or 0) > 180]
            self.add_many("EC.SNAPSHOT_OLD", "ElastiCache", old, "LOW", "Recursos ociosos",
                          "Snapshot manual com mais de 180 dias.", "Excluir snapshots obsoletos.", region, label="snapshots")
            for u in d.get("update_actions", []):
                if u.get("ServiceUpdateType") != "security-update":
                    continue
                self.add("EC.SECURITY_UPDATE_PENDING", "ElastiCache", u.get("ReplicationGroupId") or u.get("CacheClusterId"),
                         sevmap.get(u.get("ServiceUpdateSeverity"), "MEDIUM"), "Vulnerabilidades (CVE)",
                         f"Atualização de segurança pendente: {u.get('ServiceUpdateName')} (severidade {u.get('ServiceUpdateSeverity')}).",
                         f"Aplicar via batch-apply-update-action até {u.get('ServiceUpdateRecommendedApplyByDate')}.", region)

    # ------------------------------------------------------------------
    def c_opensearch(self):
        for region, d in self.each("opensearch"):
            for dm in d.get("domains", []):
                n, arn = dm.get("DomainName"), dm.get("ARN")
                in_vpc = bool(dig(dm, "VPCOptions.VPCId"))
                pol_public = public_allow(dm.get("AccessPolicies"))
                fgac = dig(dm, "AdvancedSecurityOptions.Enabled")
                if not in_vpc:
                    sev = "CRITICAL" if (pol_public and not fgac) else ("HIGH" if pol_public else "MEDIUM")
                    self.add("OS.PUBLIC", "OpenSearch", n, sev, "Exposição pública",
                             "Domínio com endpoint público" + (" e access policy aberta para '*'" if pol_public else "") +
                             ("" if fgac else " sem fine-grained access control") + ".",
                             "Migrar para VPC (exige recriação) ou restringir a access policy por IAM/IP e habilitar FGAC.",
                             region, arn)
                    self.expose("OpenSearch público", n, region, dm.get("Endpoint"),
                                ("FGAC ativo" if fgac else "sem FGAC") + (" · access policy aberta ('*')" if pol_public else " · access policy restrita")
                                + ("" if dig(dm, "DomainEndpointOptions.EnforceHTTPS") else " · HTTPS não obrigatório"),
                                "Domínio criado com endpoint público (fora de VPC): acessível pela internet, limitado só pela access policy/FGAC.",
                                "Recriar o domínio em VPC (sub-redes privadas) ou, no mínimo, restringir a access policy por IAM/IP e habilitar FGAC.",
                                "", "CRITICAL" if (pol_public and not fgac) else "HIGH")
                if not dig(dm, "DomainEndpointOptions.EnforceHTTPS"):
                    self.add("OS.NO_HTTPS", "OpenSearch", n, "HIGH", "Criptografia em trânsito",
                             "HTTPS não é obrigatório no endpoint.", "Habilitar EnforceHTTPS.", region, arn)
                if dig(dm, "DomainEndpointOptions.TLSSecurityPolicy") == "Policy-Min-TLS-1-0-2019-07":
                    self.add("OS.WEAK_TLS", "OpenSearch", n, "MEDIUM", "Criptografia em trânsito",
                             "Política TLS permite TLS 1.0/1.1.", "Usar Policy-Min-TLS-1-2-PFS-2023-10.", region, arn)
                if not dig(dm, "NodeToNodeEncryptionOptions.Enabled"):
                    self.add("OS.NO_N2N", "OpenSearch", n, "MEDIUM", "Criptografia em trânsito",
                             "Criptografia node-to-node desabilitada.", "Habilitar NodeToNodeEncryption.", region, arn)
                if not dig(dm, "EncryptionAtRestOptions.Enabled"):
                    self.add("OS.NO_REST_ENC", "OpenSearch", n, "HIGH", "Criptografia em repouso",
                             "Criptografia em repouso desabilitada.", "Habilitar EncryptionAtRest (KMS).", region, arn)
                if not fgac:
                    self.add("OS.NO_FGAC", "OpenSearch", n, "MEDIUM", "Identidade e acesso",
                             "Fine-grained access control desabilitado.", "Habilitar FGAC com usuário mestre IAM/SAML.", region, arn)
                cc = dm.get("ClusterConfig", {})
                if not cc.get("ZoneAwarenessEnabled") or (cc.get("InstanceCount") or 1) < 2:
                    self.add("OS.NO_MULTI_AZ", "OpenSearch", n, "MEDIUM", "Disponibilidade e backup",
                             f"Domínio sem zone awareness ou com {cc.get('InstanceCount')} nó(s).",
                             "Habilitar zone awareness (2–3 AZs), réplicas e masters dedicados (3) em produção.", region, arn)
                if not dig(dm, "LogPublishingOptions.AUDIT_LOGS.Enabled"):
                    self.add("OS.NO_AUDIT", "OpenSearch", n, "LOW", "Logs e monitoramento",
                             "Audit logs não publicados.", "Habilitar AUDIT_LOGS (requer FGAC).", region, arn)
                ev = dm.get("EngineVersion") or ""
                targets = [t for cv in dm.get("CompatibleVersions", []) for t in cv.get("TargetVersions", [])]
                sso = dm.get("ServiceSoftwareOptions") or {}
                status = "ok"
                if sso.get("UpdateAvailable"):
                    status = "service software desatualizado"
                    self.add("OS.SOFTWARE_UPDATE", "OpenSearch", n, "MEDIUM", "Vulnerabilidades (CVE)",
                             f"Atualização de service software disponível ({sso.get('CurrentVersion')} → {sso.get('NewVersion')}); normalmente contém correções de segurança.",
                             "Aplicar start-service-software-update (fora do horário de pico).", region, arn)
                if ev.startswith("Elasticsearch_"):
                    status = "engine legado"
                    self.add("OS.LEGACY_ES", "OpenSearch", n, "MEDIUM", "Versões e EOL",
                             f"Engine legado {ev} (Elasticsearch). Versões antigas têm suporte limitado/Extended Support.",
                             f"Planejar upgrade para OpenSearch ({vmax(targets) or 'versão mais recente'}).", region, arn)
                elif targets:
                    status = status if status != "ok" else "upgrade disponível"
                self.ver("OpenSearch", n, region, "engine", ev, vmax(targets), status, None,
                         f"service software {sso.get('CurrentVersion')}")

    # ------------------------------------------------------------------
    def c_eks(self):
        for region, d in self.each("eks"):
            vers = d.get("cluster_versions") or {}
            subnet_az = {}
            for r2, e in self.each("ec2"):
                if r2 == region:
                    subnet_az = {s["SubnetId"]: s.get("AZ") for s in e.get("subnets", [])}
            for item in d.get("clusters", []):
                cl = item.get("cluster", {})
                n, arn, v = cl.get("name"), cl.get("arn"), cl.get("version")
                vi = vers.get(v) or {}
                vs = (vi.get("versionStatus") or vi.get("status") or "").upper()
                eos = vi.get("endOfStandardSupportDate")
                eoe = vi.get("endOfExtendedSupportDate")
                latest = vmax(list(vers.keys()))
                status = vs.lower() or "verificar"
                if "UNSUPPORTED" in vs or (days_until(eoe) is not None and days_until(eoe) < 0):
                    self.add("EKS.UNSUPPORTED", "EKS", n, "HIGH", "Versões e EOL",
                             f"Kubernetes {v} sem suporte (fim do extended support: {eoe}).",
                             f"Atualizar com urgência (uma minor por vez) até {latest}.", region, arn)
                elif "EXTENDED" in vs or (days_until(eos) is not None and days_until(eos) < 0):
                    self.add("EKS.EXTENDED_SUPPORT", "EKS", n, "MEDIUM", "Versões e EOL",
                             f"Kubernetes {v} em extended support (custo 6x maior no control plane; fim: {eoe}).",
                             f"Planejar upgrade para {latest}; verificar EKS Upgrade Insights antes.", region, arn)
                elif days_until(eos) is not None and days_until(eos) < 120:
                    self.add("EKS.EOS_SOON", "EKS", n, "LOW", "Versões e EOL",
                             f"Suporte padrão do Kubernetes {v} termina em {eos}.", "Agendar upgrade.", region, arn)
                self.ver("EKS", n, region, "Kubernetes (control plane)", v, latest, status, eos,
                         f"platform {cl.get('platformVersion')}" + (f"; upgradePolicy {dig(cl, 'upgradePolicy.supportType')}" if dig(cl, 'upgradePolicy.supportType') else ""))
                rvc = cl.get("resourcesVpcConfig", {})
                if rvc.get("endpointPublicAccess"):
                    cidrs = rvc.get("publicAccessCidrs") or ["0.0.0.0/0"]
                    openall = "0.0.0.0/0" in cidrs
                    self.add("EKS.PUBLIC_ENDPOINT", "EKS", n, "HIGH" if openall else "LOW", "Exposição pública",
                             "API do cluster exposta à internet" + (" para 0.0.0.0/0." if openall else f" restrita a {len(cidrs)} CIDR(s)."),
                             "Habilitar endpoint privado e desabilitar o público (ou restringir publicAccessCidrs a IPs corporativos/VPN).",
                             region, arn, {"cidrs": cidrs})
                    self.expose("EKS API", n, region, cl.get("endpoint"),
                                ("Aberto para 0.0.0.0/0" if openall else "Restrito a " + ", ".join(cidrs[:5]))
                                + (" · endpoint privado também ativo" if rvc.get("endpointPrivateAccess") else ""),
                                "O endpoint público da API do Kubernetes está habilitado (endpointPublicAccess=true).",
                                "Desabilitar o endpoint público e usar o privado (via VPN/bastion SSM); se precisar manter, restringir publicAccessCidrs.",
                                "", "HIGH" if openall else "LOW")
                if not any("secrets" in (e.get("resources") or []) for e in cl.get("encryptionConfig") or []):
                    self.add("EKS.NO_SECRETS_ENCRYPTION", "EKS", n, "MEDIUM", "Criptografia em repouso",
                             "Envelope encryption de Secrets do Kubernetes com KMS não configurado.",
                             "aws eks associate-encryption-config com chave KMS (irreversível; planejar).", region, arn)
                enabled_logs = {t for lg in dig(cl, "logging.clusterLogging", []) or [] if lg.get("enabled")
                                for t in lg.get("types", [])}
                miss = {"api", "audit", "authenticator"} - enabled_logs
                if miss:
                    self.add("EKS.LOGGING", "EKS", n, "MEDIUM" if "audit" in miss else "LOW", "Logs e monitoramento",
                             "Logs do control plane desabilitados: " + ", ".join(sorted(miss)) + ".",
                             "Habilitar ao menos api, audit e authenticator (CloudWatch Logs) e definir retenção.", region, arn)
                if dig(cl, "accessConfig.authenticationMode") == "CONFIG_MAP":
                    self.add("EKS.AUTH_CONFIGMAP", "EKS", n, "LOW", "Identidade e acesso",
                             "Autenticação somente via aws-auth ConfigMap (frágil, sem auditoria na API AWS).",
                             "Migrar para authenticationMode API_AND_CONFIG_MAP → API (access entries).", region, arn)
                for ng in item.get("nodegroups", []):
                    ngl = f"{n}/{ng.get('nodegroupName')}"
                    if ng.get("version") and v and ng.get("version") != v:
                        self.add("EKS.NODEGROUP_SKEW", "EKS", ngl, "MEDIUM", "Versões e EOL",
                                 f"Node group em Kubernetes {ng.get('version')} e control plane em {v}.",
                                 "Atualizar o node group (update-nodegroup-version) para a versão do control plane.", region)
                    self.ver("EKS", ngl, region, "Node group AMI", f"{ng.get('version')} / {ng.get('releaseVersion')}",
                             None, "verificar", None, f"amiType {ng.get('amiType')}")
                    ra = ng.get("remoteAccess") or {}
                    if ra.get("ec2SshKey") and not ra.get("sourceSecurityGroups"):
                        self.add("EKS.NODEGROUP_SSH_OPEN", "EKS", ngl, "HIGH", "Exposição pública",
                                 "Node group com acesso SSH remoto sem restrição de SG de origem (porta 22 aberta para 0.0.0.0/0).",
                                 "Remover remoteAccess (recriar node group) e usar SSM Session Manager.", region)
                    if (ng.get("amiType") or "").startswith("AL2_"):
                        past = (days_until("2026-06-30") or 0) < 0
                        self.add("EKS.AL2_AMI", "EKS", ngl, "HIGH" if past else "MEDIUM", "Versões e EOL",
                                 "Node group usa AMI Amazon Linux 2: o EKS não publica AMIs AL2 para Kubernetes 1.33+ e o AL2 "
                                 + ("atingiu" if past else "atinge") + " fim de suporte em 30/06/2026.",
                                 "Migrar o node group para AL2023 ou Bottlerocket (novo node group + drain).", region)
                    azs = {subnet_az.get(s) for s in ng.get("subnets") or [] if subnet_az.get(s)}
                    if len(azs) == 1:
                        self.add("EKS.NODEGROUP_SINGLE_AZ", "EKS", ngl, "MEDIUM", "Disponibilidade e backup",
                                 "Node group em sub-redes de uma única AZ.", "Usar sub-redes em 2–3 AZs.", region)
                    if (dig(ng, "scalingConfig.desiredSize") or 0) < 2:
                        self.add("EKS.NODEGROUP_SINGLE_NODE", "EKS", ngl, "LOW", "Disponibilidade e backup",
                                 "Node group com menos de 2 nós.", "Usar min/desired >= 2 em produção.", region)
                    for iss in dig(ng, "health.issues", []) or []:
                        self.add("EKS.NODEGROUP_HEALTH", "EKS", ngl, "MEDIUM", "Disponibilidade e backup",
                                 f"Problema de saúde: {iss.get('code')} - {iss.get('message')}", "Corrigir conforme o código.", region)
                for ad in item.get("addons", []):
                    av = ad.get("available") or {}
                    best = vmax(av.get("all") or [])
                    cur = ad.get("version")
                    st = "ok"
                    if best and cur and vkey(best) > vkey(cur):
                        st = "desatualizado"
                        self.add("EKS.ADDON_OUTDATED", "EKS", f"{n}/{ad.get('name')}", "LOW", "Versões e EOL",
                                 f"Add-on {ad.get('name')} em {cur}; disponível {best} (padrão: {(av.get('default') or ['-'])[0]}).",
                                 "Atualizar o add-on (update-addon) testando em staging.", region)
                    for iss in dig(ad, "health.issues", []) or []:
                        self.add("EKS.ADDON_HEALTH", "EKS", f"{n}/{ad.get('name')}", "MEDIUM", "Configuração",
                                 f"Add-on com problema: {iss.get('code')} - {iss.get('message')}", "Corrigir o add-on.", region)
                    self.ver("EKS", f"{n}/{ad.get('name')}", region, "add-on", cur, best, st)
                for ins in item.get("insights", []):
                    st = dig(ins, "insightStatus.status")
                    if st in ("WARNING", "ERROR"):
                        self.add("EKS.INSIGHT", "EKS", n, "MEDIUM" if st == "ERROR" else "LOW",
                                 "Versões e EOL" if ins.get("category") == "UPGRADE_READINESS" else "Configuração",
                                 f"EKS Insight ({ins.get('category')}): {ins.get('name')} — {dig(ins, 'insightStatus.reason') or ''}",
                                 "Ver detalhes com aws eks describe-insight e corrigir antes do próximo upgrade.", region, arn,
                                 source="EKS Insights")

    # ------------------------------------------------------------------
    def c_ecs(self):
        for region, d in self.each("ecs"):
            used_td = defaultdict(list)
            for s in d.get("services", []):
                sl = f"{s.get('clusterName')}/{s.get('serviceName')}"
                used_td[s.get("taskDefinition")].append(sl)
                if dig(s, "networkConfiguration.awsvpcConfiguration.assignPublicIp") == "ENABLED":
                    self.add("ECS.PUBLIC_IP", "ECS", sl, "MEDIUM", "Exposição pública",
                             "Serviço atribui IP público às tasks.",
                             "Usar sub-redes privadas + NAT/VPC endpoints e publicar via load balancer.", region, s.get("serviceArn"))
                if s.get("desiredCount") == 0:
                    self.add("ECS.SERVICE_IDLE", "ECS", sl, "LOW", "Recursos ociosos",
                             "Serviço com desiredCount=0.", "Excluir o serviço (e recursos associados) se não for usado.",
                             region, s.get("serviceArn"))
                elif s.get("desiredCount") == 1:
                    self.add("ECS.SINGLE_TASK", "ECS", sl, "LOW", "Disponibilidade e backup",
                             "Serviço com apenas 1 task (sem redundância entre AZs).",
                             "Usar >= 2 tasks distribuídas em AZs (e Auto Scaling).", region, s.get("serviceArn"))
                if s.get("launchType") == "FARGATE" and s.get("platformVersion") not in (None, "LATEST", "1.4.0"):
                    self.add("ECS.FARGATE_PV", "ECS", sl, "LOW", "Versões e EOL",
                             f"Fargate platform version {s.get('platformVersion')} fixada (antiga).",
                             "Usar LATEST (1.4.0).", region, s.get("serviceArn"))
                if s.get("enableExecuteCommand"):
                    self.add("ECS.EXEC_ENABLED", "ECS", sl, "LOW", "Identidade e acesso",
                             "ECS Exec habilitado (shell em containers de produção).",
                             "Restringir ecs:ExecuteCommand via IAM e registrar sessões (logging + KMS) no cluster.", region,
                             s.get("serviceArn"))
                if not dig(s, "deploymentConfiguration.deploymentCircuitBreaker.enable"):
                    self.add("ECS.NO_CIRCUIT_BREAKER", "ECS", sl, "LOW", "Disponibilidade e backup",
                             "Deployment circuit breaker desabilitado (deploy quebrado não faz rollback).",
                             "Habilitar circuit breaker com rollback.", region, s.get("serviceArn"))
            for tda, td in (d.get("task_definitions") or {}).items():
                fam = f"{td.get('family')}:{td.get('revision')}"
                if td.get("networkMode") == "host":
                    self.add("ECS.TD_HOST_NETWORK", "ECS", fam, "MEDIUM", "Configuração",
                             "Task definition usa networkMode=host.", "Usar awsvpc.", region, tda)
                if td.get("pidMode") == "host" or td.get("ipcMode") == "host":
                    self.add("ECS.TD_HOST_NAMESPACE", "ECS", fam, "HIGH", "Configuração",
                             "Task compartilha namespace PID/IPC do host.", "Remover pidMode/ipcMode=host.", region, tda)
                root_c, rw_c, nolog = [], [], []
                for cd in td.get("containerDefinitions", []):
                    cn = cd.get("name")
                    if cd.get("privileged"):
                        self.add("ECS.TD_PRIVILEGED", "ECS", f"{fam}/{cn}", "HIGH", "Configuração",
                                 "Container privilegiado (acesso total ao host).", "Remover privileged=true.", region, tda)
                    caps = dig(cd, "linuxParameters.capabilities.add", []) or []
                    bad = [c for c in caps if c in ("ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE")]
                    if bad:
                        self.add("ECS.TD_CAPS", "ECS", f"{fam}/{cn}", "HIGH", "Configuração",
                                 f"Capabilities perigosas adicionadas: {', '.join(bad)}.", "Remover capabilities extras.", region, tda)
                    if not cd.get("user") or cd.get("user") in ("root", "0", "0:0"):
                        root_c.append(cn)
                    if not cd.get("readonlyRootFilesystem"):
                        rw_c.append(cn)
                    if not cd.get("logConfiguration"):
                        nolog.append(cn)
                    sus = [e for e in cd.get("environment", []) if isinstance(e, str) and SECRET_RE.search(e)]
                    if sus:
                        self.add("ECS.TD_SECRET_ENV", "ECS", f"{fam}/{cn}", "MEDIUM", "Criptografia em repouso",
                                 f"Variáveis de ambiente em texto claro com nome de segredo: {', '.join(sus[:6])}.",
                                 "Mover para 'secrets' (Secrets Manager/SSM SecureString) na task definition.", region, tda)
                    img = cd.get("image") or ""
                    tag = img.split("@")[0].rsplit(":", 1)[-1] if ":" in img.split("/")[-1] else None
                    if "@sha256" not in img and (tag in (None, "latest")):
                        self.add("ECS.TD_LATEST_TAG", "ECS", f"{fam}/{cn}", "LOW", "Versões e EOL",
                                 f"Imagem sem tag fixa ({img}); impossível rastrear versão/CVEs.",
                                 "Usar tag imutável por versão ou digest (@sha256) e ECR com tags imutáveis.", region, tda)
                    self.ver("ECS", f"{fam}/{cn}", region, "imagem", img, None, "ver Inspector/ECR")
                if root_c:
                    self.add("ECS.TD_ROOT_USER", "ECS", fam, "LOW", "Configuração",
                             f"Containers rodando como root: {', '.join(root_c[:6])}.",
                             "Definir 'user' não-root na task definition/Dockerfile.", region, tda)
                if rw_c:
                    self.add("ECS.TD_RW_ROOTFS", "ECS", fam, "LOW", "Configuração",
                             f"Sistema de arquivos raiz gravável: {', '.join(rw_c[:6])}.",
                             "readonlyRootFilesystem=true com volumes para diretórios graváveis.", region, tda)
                if nolog:
                    self.add("ECS.TD_NO_LOGS", "ECS", fam, "LOW", "Logs e monitoramento",
                             f"Containers sem logConfiguration: {', '.join(nolog[:6])}.", "Configurar awslogs/FireLens.", region, tda)
            for cl in d.get("clusters", []):
                ci = {s.get("name"): s.get("value") for s in cl.get("settings", [])}
                if ci.get("containerInsights") in (None, "disabled"):
                    self.add("ECS.NO_INSIGHTS", "ECS", cl.get("clusterName"), "LOW", "Logs e monitoramento",
                             "Container Insights desabilitado.", "Habilitar containerInsights (enhanced).", region, cl.get("clusterArn"))
                if not cl.get("activeServicesCount") and not cl.get("runningTasksCount") and not cl.get("registeredContainerInstancesCount"):
                    self.add("ECS.CLUSTER_EMPTY", "ECS", cl.get("clusterName"), "LOW", "Recursos ociosos",
                             "Cluster ECS sem serviços, tasks ou instâncias.", "Excluir o cluster.", region, cl.get("clusterArn"))
            for ci in d.get("container_instances", []):
                vi = ci.get("versionInfo") or {}
                self.ver("ECS", f"{ci.get('cluster')}/{ci.get('ec2InstanceId')}", region, "ECS agent / Docker",
                         f"agent {vi.get('agentVersion')} / docker {vi.get('dockerVersion')}", None, "verificar")
                if ci.get("agentConnected") is False:
                    self.add("ECS.AGENT_DISCONNECTED", "ECS", ci.get("ec2InstanceId"), "MEDIUM", "Disponibilidade e backup",
                             "ECS agent desconectado.", "Atualizar/reiniciar o agent ou substituir a instância.", region)
            if (d.get("active_task_definition_count") or 0) > 1000:
                self.add("ECS.TD_SPRAWL", "ECS", f"{d['active_task_definition_count']} task definitions", "LOW",
                         "Recursos ociosos", "Muitas revisões de task definition ativas.",
                         "Desregistrar revisões antigas (mantêm imagens/variáveis antigas acessíveis).", region)

    # ------------------------------------------------------------------
    def c_ecr(self):
        for region, d in self.each("ecr"):
            enhanced = dig(d, "registry_scanning.scanType") == "ENHANCED"
            no_scan, mutable, nolc = [], [], []
            for r in d.get("repositories", []):
                n, arn = r.get("repositoryName"), r.get("repositoryArn")
                if public_allow(r.get("policy")):
                    self.add("ECR.PUBLIC_POLICY", "ECR", n, "HIGH", "Exposição pública",
                             "Repositório com policy que permite acesso de qualquer principal.",
                             "Restringir a policy a contas/organização específicas.", region, arn)
                if not enhanced and not dig(r, "imageScanningConfiguration.scanOnPush"):
                    no_scan.append((n, arn, None))
                if r.get("imageTagMutability") == "MUTABLE":
                    mutable.append((n, arn, None))
                if not r.get("hasLifecyclePolicy"):
                    nolc.append((n, arn, None))
            self.add_many("ECR.NO_SCAN", "ECR", no_scan, "MEDIUM", "Vulnerabilidades (CVE)",
                          "Repositório sem scan de vulnerabilidades (scan on push desligado e registry sem Enhanced Scanning).",
                          "Habilitar Enhanced Scanning (Inspector) no registry com varredura contínua.", region, label="repositórios")
            self.add_many("ECR.MUTABLE_TAGS", "ECR", mutable, "LOW", "Configuração",
                          "Tags mutáveis (uma tag pode ser sobrescrita por outra imagem).",
                          "Definir imageTagMutability=IMMUTABLE.", region, label="repositórios")
            self.add_many("ECR.NO_LIFECYCLE", "ECR", nolc, "LOW", "Recursos ociosos",
                          "Sem lifecycle policy (imagens antigas e vulneráveis acumulam).",
                          "Criar lifecycle policy (ex.: manter últimas N imagens, expirar untagged).", region, label="repositórios")

    # ------------------------------------------------------------------
    def c_lambda(self):
        for region, d in self.each("lambda"):
            for f in d.get("functions", []):
                n, arn, rt = f.get("FunctionName"), f.get("FunctionArn"), f.get("Runtime")
                if rt:
                    dep = LAMBDA_RUNTIME_DEPRECATION.get(rt)
                    left = days_until(dep) if dep else None
                    st = "ok" if dep is None else ("deprecado" if left < 0 else ("deprecação < 180 dias" if left < 180 else "suportado"))
                    if dep and left < 0:
                        self.add("LAMBDA.RUNTIME_DEPRECATED", "Lambda", n, "HIGH", "Versões e EOL",
                                 f"Runtime {rt} deprecado desde {dep}: sem patches de segurança; criação/atualização será bloqueada.",
                                 "Migrar para o runtime suportado mais recente da linguagem (ex.: nodejs22.x/24.x, python3.13/3.14).",
                                 region, arn)
                    elif dep and left < 180:
                        self.add("LAMBDA.RUNTIME_EOL_SOON", "Lambda", n, "MEDIUM", "Versões e EOL",
                                 f"Runtime {rt} será deprecado em {dep} ({left} dias).", "Planejar migração de runtime.", region, arn)
                    self.ver("Lambda", n, region, "runtime", rt, None, st if dep else "verificar", dep)
                else:
                    self.ver("Lambda", n, region, "imagem de container", f.get("PackageType"), None, "ver Inspector")
                for u in f.get("FunctionUrls", []):
                    if u.get("AuthType") == "NONE":
                        self.add("LAMBDA.URL_NO_AUTH", "Lambda", n, "HIGH", "Exposição pública",
                                 "Function URL pública sem autenticação (AuthType=NONE).",
                                 "Usar AuthType=AWS_IAM, ou publicar via API Gateway/CloudFront com auth e WAF.", region, arn)
                        self.expose("Lambda Function URL", n, region, u.get("Url"), "AuthType=NONE · sem WAF/throttling",
                                    "A função tem Function URL pública sem autenticação: qualquer pessoa na internet pode invocá-la.",
                                    "Usar AuthType=AWS_IAM ou publicar via API Gateway/CloudFront com autenticação, WAF e throttling.",
                                    "", "HIGH")
                if public_allow(f.get("Policy")):
                    self.add("LAMBDA.PUBLIC_POLICY", "Lambda", n, "HIGH", "Exposição pública",
                             "Resource policy permite invocação por qualquer principal sem condição (SourceArn/SourceAccount).",
                             "Adicionar aws:SourceArn/aws:SourceAccount ou restringir o Principal.", region, arn)
                sus = [e for e in f.get("EnvVarNames", []) if SECRET_RE.search(e)]
                if sus:
                    self.add("LAMBDA.SECRET_ENV", "Lambda", n, "MEDIUM", "Criptografia em repouso",
                             f"Variáveis de ambiente com nome de segredo: {', '.join(sus[:6])}"
                             + ("" if f.get("KMSKeyArn") else " (sem CMK própria)") + ".",
                             "Buscar segredos em runtime no Secrets Manager/SSM (extensão Parameters and Secrets).", region, arn)
                age = days_since(f.get("LastModified"))
                if age and age > 730:
                    self.add("LAMBDA.STALE", "Lambda", n, "LOW", "Recursos ociosos",
                             f"Função sem alteração há {age} dias (pode estar abandonada; dependências sem atualização).",
                             "Verificar invocações (CloudWatch) e remover se não utilizada.", region, arn)

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # API Gateway (REST v1, HTTP e WebSocket v2)
    # ------------------------------------------------------------------
    @staticmethod
    def apigw_integration(ep):
        """Classifica a integracao. Padrao aprovado: VPC Link, Lambda ou Mock. Demais = ponto de risco."""
        t = (ep.get("integrationType") or "").upper()
        conn = (ep.get("connectionType") or "").upper()
        uri = ep.get("integrationUri") or ""
        if conn == "VPC_LINK":
            return "VPC Link", True
        if t == "MOCK":
            return "Mock", True
        if t in ("AWS", "AWS_PROXY") and (":lambda:" in uri or "function:" in uri):
            return "Lambda", True
        if t in ("AWS", "AWS_PROXY"):
            svc = ep.get("integrationSubtype") or (re.search(r":apigateway:[^:]*:([^:]+):", uri) or [None, "serviço AWS"])[1]
            return f"Serviço AWS direto ({svc})", False
        if t in ("HTTP", "HTTP_PROXY"):
            return ("HTTP sem TLS (internet)" if uri.lower().startswith("http://") else "HTTP público (internet)"), False
        if not t:
            return "Sem integração", False
        return t, False

    @staticmethod
    def apigw_auth(ep, websocket=False):
        """Retorna (rotulo_autorizacao, rotulo_header_authorization, protegido)."""
        at = (ep.get("authorizationType") or "NONE").upper()
        az = ep.get("authorizer") or {}
        src = az.get("identitySource")
        srcs = [x.strip() for x in (src if isinstance(src, list) else str(src or "").split(",")) if x and x.strip()]
        has_auth_hdr = any("header.authorization" in x.lower() for x in srcs)
        name = f" '{az.get('name')}'" if az.get("name") else ""
        if at == "AWS_IAM":
            return "IAM (SigV4)", "Sim — assinatura SigV4 no header Authorization", True
        if at in ("COGNITO_USER_POOLS", "JWT"):
            lbl = "Cognito" if at.startswith("COGNITO") else "JWT"
            return f"{lbl}{name}", ("Sim — " + ", ".join(srcs)) if srcs else "Sim — Authorization (padrão)", True
        if at == "CUSTOM":
            if has_auth_hdr:
                return f"Lambda authorizer{name}", "Sim — " + ", ".join(srcs), True
            return f"Lambda authorizer{name}", ("Não — identidade via " + ", ".join(srcs)) if srcs else "Não declarado", True
        if ep.get("authHeaderParam") is not None:
            return "Nenhuma", "Declarado na request, mas NADA valida (sem authorizer)", False
        if ep.get("apiKeyRequired"):
            return "Somente API key", "Não (x-api-key não é autenticação)", False
        return "Nenhuma", "Não", False

    def c_apigw(self):
        cf_origins = {}
        for ds in self.g("cloudfront").get("distributions", []):
            for o in ds.get("Origins", []):
                cf_origins[(o.get("DomainName") or "").lower()] = bool(ds.get("WebACLId"))
        for region, d in self.each("apigateway"):
            dom_by_api = defaultdict(list)
            all_domains = {}
            for dm in d.get("domains", []):
                all_domains[dm.get("domainName")] = {"name": dm.get("domainName"), "policy": dm.get("securityPolicy"),
                                                    "types": dm.get("endpointTypes"), "mtls": dm.get("mtls"),
                                                    "target": dm.get("target"), "maps": dm.get("mappings", [])}
            for dm in d.get("v2_domains", []):
                cur = all_domains.setdefault(dm.get("DomainName"), {"name": dm.get("DomainName"), "maps": []})
                cur.setdefault("policy", (dm.get("SecurityPolicies") or [None])[0])
                cur.setdefault("types", dm.get("EndpointTypes"))
                cur.setdefault("target", dm.get("Target"))
                cur["mtls"] = cur.get("mtls") or dm.get("Mtls")
                for m in dm.get("Mappings", []):
                    if m not in cur["maps"]:
                        cur["maps"].append(m)
            for dn, dm in all_domains.items():
                for m in dm["maps"]:
                    dom_by_api[m.get("apiId")].append({"domain": dn, "stage": m.get("stage"), "basePath": m.get("basePath"),
                                                      "policy": dm.get("policy"), "mtls": dm.get("mtls"), "target": dm.get("target")})
                if not dm["maps"]:
                    self.add("APIGW.DOMAIN_UNUSED", "API Gateway", dn, "LOW", "Recursos ociosos",
                             "Custom domain sem nenhuma API mapeada.", "Mapear a API correta ou excluir o domínio (e o registro DNS).", region)
                pol = dm.get("policy") or ""
                if "TLS_1_0" in pol:
                    self.add("APIGW.DOMAIN_TLS10", "API Gateway", dn, "MEDIUM", "Criptografia em trânsito",
                             f"Custom domain com política {pol}: aceita TLS 1.0 e 1.1.",
                             "Trocar para TLS_1_2 ou, melhor, uma política aprimorada SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09 / "
                             "SecurityPolicy_TLS13_1_3_2025_09 com endpointAccessMode=STRICT.", region)
            apis = [("REST", a) for a in d.get("rest_apis", [])] + [(a.get("ProtocolType") or "HTTP", a) for a in d.get("http_apis", [])]
            for kind, a in apis:
                rest = kind == "REST"
                aid = a.get("id") if rest else a.get("ApiId")
                name = a.get("name") if rest else a.get("Name")
                label = f"{name} ({aid})"
                ws = kind == "WEBSOCKET"
                types = a.get("endpointTypes") or [] if rest else ["REGIONAL"]
                private = "PRIVATE" in types
                stages = a.get("stages") if rest else a.get("Stages")
                stages = stages or []
                deployed = bool(stages)
                default_url = (f"https://{aid}.execute-api.{region}.amazonaws.com" if rest else a.get("ApiEndpoint"))
                default_on = not (a.get("disableExecuteApiEndpoint") if rest else a.get("DisableExecuteApiEndpoint"))
                doms = dom_by_api.get(aid, [])
                policy = load_policy(a.get("policy")) if rest else None
                rp_restricts = bool(policy) and not public_allow(policy) and any(has_restrictive_condition(st) for st in statements(policy))
                fronted_cf = [h for h, waf in cf_origins.items() if h.startswith(f"{aid}.execute-api") or any(h == x["domain"] for x in doms)]
                cf_waf = any(cf_origins[h] for h in fronted_cf)
                if rest:
                    waf_by_stage = {st.get("stageName"): bool(st.get("webAclArn")) for st in stages}
                    waf_ok = bool(stages) and all(waf_by_stage.values())
                    waf_txt = ("Sim (todos os stages)" if waf_ok else ("Parcial: " + ", ".join(f"{k}={'sim' if v else 'não'}" for k, v in waf_by_stage.items())
                               if any(waf_by_stage.values()) else "Não")) if stages else "— (sem stage)"
                else:
                    waf_ok = cf_waf
                    waf_txt = "Via CloudFront" if cf_waf else "Não suportado em HTTP/WebSocket API (sem CloudFront+WAF na frente)"
                if cf_waf and rest and not waf_ok:
                    waf_ok, waf_txt = True, waf_txt + " · CloudFront com WAF na frente"
                api_tls = a.get("securityPolicy") if rest else None
                eps, no_auth, bad_integ, low_to, hdr_fake = [], [], [], [], []
                for ep in (a.get("endpoints") if rest else a.get("Endpoints")) or []:
                    method = ep.get("method") or ""
                    path = ep.get("path") or ""
                    is_route_needing_auth = (path == "$connect") if ws else (method.upper() != "OPTIONS")
                    auth_lbl, hdr_lbl, protected = self.apigw_auth(ep, ws)
                    integ_lbl, integ_ok = self.apigw_integration(ep)
                    to = ep.get("timeoutMs")
                    row = {"method": method, "path": path, "auth": auth_lbl, "auth_header": hdr_lbl,
                           "api_key": bool(ep.get("apiKeyRequired")), "integration": integ_lbl, "integration_ok": integ_ok,
                           "integration_type": ep.get("integrationType"), "connection": ep.get("connectionType"),
                           "backend": ep.get("integrationUri"), "timeout_ms": to,
                           "timeout_low": bool(to) and to < 29000, "protected": protected or not is_route_needing_auth}
                    eps.append(row)
                    key = f"{method} {path}" if rest else path
                    if is_route_needing_auth and not protected:
                        no_auth.append(key)
                    if ep.get("authHeaderParam") is not None and not protected:
                        hdr_fake.append(key)
                    if not integ_ok and (ep.get("integrationType") or ws is False):
                        bad_integ.append(f"{key} → {integ_lbl}" + (f" ({ep.get('integrationUri')})" if ep.get("integrationUri") else ""))
                    if row["timeout_low"]:
                        low_to.append(f"{key}: {to / 1000:.1f}s")
                tls_list = ([f"API: {api_tls or 'não definida (endpoint padrão)'}"] if rest else ["API: TLS 1.2+ (fixo no serviço)"]) + \
                           [f"{x['domain']}: {x.get('policy') or '?'}" for x in doms]
                gid = hashlib.sha1(f"{self.acct}|{region}|{aid}".encode()).hexdigest()[:12]
                self.gateways[gid] = {"id": gid, "account_id": self.acct, "region": region, "api_id": aid, "name": name,
                                      "kind": kind, "types": types, "deployed": deployed,
                                      "stages": [st.get("stageName") or st.get("StageName") for st in stages],
                                      "waf": waf_txt, "custom_domains": doms, "default_endpoint": default_url if default_on else None,
                                      "tls": tls_list, "resource_policy": ("restringe origem" if rp_restricts else ("presente" if policy else "nenhuma")),
                                      "endpoints": eps}
                n_ep = len(eps)
                self.add("APIGW.INVENTORY", "API Gateway", label, "INFO", "Configuração",
                         f"Inventário do gateway {kind}: {n_ep} endpoint(s); {len(no_auth)} sem autorização; {len(bad_integ)} integração(ões) fora do padrão "
                         f"(VPC Link/Lambda/Mock); {len(low_to)} com timeout < 29s; WAF: {waf_txt}; custom domain: {'sim' if doms else 'não'}.",
                         "Abrir o detalhe para ver todos os endpoints com autorização, header Authorization, integração e timeout.",
                         region, evidence={"tls": tls_list, "stages": self.gateways[gid]["stages"]}, gateway=gid)
                public = not private
                if not deployed:
                    self.add("APIGW.NOT_DEPLOYED", "API Gateway", label, "LOW", "Recursos ociosos",
                             "API sem nenhum stage implantado (não deployada): não serve tráfego, mas mantém configuração e permissões.",
                             "Excluir a API se estiver abandonada, ou implantar num stage com as proteções corretas.", region, gateway=gid)
                if no_auth and public and deployed:
                    sev = "HIGH" if not waf_ok and not rp_restricts else "MEDIUM"
                    self.add("APIGW.NO_AUTH", "API Gateway", label, sev, "Identidade e acesso",
                             f"{len(no_auth)} de {n_ep} endpoint(s) sem autorização (authorizationType NONE/sem authorizer)"
                             + (" e sem WAF" if not waf_ok else "") + (" — a resource policy restringe a origem" if rp_restricts else "") + ".",
                             "Configurar authorizer (Cognito/JWT, Lambda authorizer com header Authorization ou IAM) em todos os métodos; "
                             "se o endpoint for público por desenho, documentar e aplicar WAF + throttling + usage plan.",
                             region, evidence={"endpoints_sem_autorizacao": no_auth[:200]}, gateway=gid)
                if hdr_fake:
                    self.add("APIGW.AUTH_HEADER_NOT_VALIDATED", "API Gateway", label, "MEDIUM", "Identidade e acesso",
                             f"{len(hdr_fake)} endpoint(s) exigem o header Authorization na requisição, mas nenhum authorizer valida o valor "
                             "(qualquer texto passa; a validação fica só no backend, se existir).",
                             "Associar um authorizer (Lambda/Cognito/JWT) ao método ou garantir validação no backend e documentar.",
                             region, evidence={"endpoints": hdr_fake[:200]}, gateway=gid)
                if public and deployed and not waf_ok:
                    self.add("APIGW.NO_WAF", "API Gateway", label, "MEDIUM", "Exposição pública",
                             f"API pública sem AWS WAF ({waf_txt}).",
                             ("Associar Web ACL regional (regras gerenciadas Core/KnownBadInputs/IP reputation + rate-based) a cada stage."
                              if rest else "HTTP/WebSocket API não aceita WAF: colocar CloudFront com WAF na frente e restringir o acesso direto, "
                                           "ou migrar para REST API se precisar de WAF nativo."),
                             region, gateway=gid)
                if public and deployed and not doms:
                    self.add("APIGW.NO_CUSTOM_DOMAIN", "API Gateway", label, "MEDIUM", "Exposição pública",
                             "Gateway sem custom domain: clientes usam o endpoint padrão execute-api (padrão exigido: todo gateway com custom domain).",
                             "Criar custom domain com certificado ACM e política TLS aprimorada, mapear a API e desabilitar o endpoint padrão "
                             "(disableExecuteApiEndpoint=true).", region, gateway=gid)
                if doms and default_on and public:
                    self.add("APIGW.DEFAULT_ENDPOINT_ENABLED", "API Gateway", label, "MEDIUM", "Exposição pública",
                             "Há custom domain, mas o endpoint padrão execute-api continua ativo: permite contornar o domínio "
                             "(mTLS, política TLS e controles de borda do domínio).",
                             "Definir disableExecuteApiEndpoint=true e redeployar o stage.", region, gateway=gid)
                if rest and public and deployed:
                    if api_tls and "TLS_1_0" in api_tls:
                        self.add("APIGW.API_TLS10", "API Gateway", label, "MEDIUM", "Criptografia em trânsito",
                                 f"Política TLS da API {api_tls} aceita TLS 1.0/1.1.",
                                 "update-rest-api com securityPolicy SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09 (ou _TLS13_1_3_) e endpointAccessMode STRICT.",
                                 region, gateway=gid)
                    elif not api_tls and default_on:
                        self.add("APIGW.API_TLS_DEFAULT", "API Gateway", label, "LOW", "Criptografia em trânsito",
                                 "Endpoint padrão sem política TLS explícita (política legada do serviço).",
                                 "Definir securityPolicy aprimorada (SecurityPolicy_*) com endpointAccessMode STRICT, ou desabilitar o endpoint padrão.",
                                 region, gateway=gid)
                    pols = [api_tls or ""] + [x.get("policy") or "" for x in doms]
                    if not any("PQ" in x for x in pols):
                        self.add("APIGW.NO_PQ", "API Gateway", label, "LOW", "Criptografia pós-quântica",
                                 "Nenhuma política TLS com troca de chaves pós-quântica (PQ) na API ou nos domínios.",
                                 "Avaliar SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09 (API e custom domain) para dados com longa vida de confidencialidade.",
                                 region, gateway=gid)
                if bad_integ:
                    sev = "HIGH" if any("sem TLS" in x for x in bad_integ) else "MEDIUM"
                    self.add("APIGW.INTEGRATION_RISK", "API Gateway", label, sev, "Exposição pública",
                             f"{len(bad_integ)} endpoint(s) com integração fora do padrão (VPC Link, Lambda ou Mock): "
                             "backend chamado direto pela internet ou serviço AWS exposto sem camada de aplicação.",
                             "Migrar backends HTTP para VPC Link (NLB/ALB privado) ou Lambda; para integrações diretas com serviços AWS, "
                             "restringir a role de integração ao mínimo e validar o payload. Nunca usar http:// sem TLS.",
                             region, evidence={"endpoints": bad_integ[:200]}, gateway=gid)
                if low_to:
                    self.add("APIGW.TIMEOUT_LOW", "API Gateway", label, "LOW", "Disponibilidade e backup",
                             f"{len(low_to)} endpoint(s) com timeout de integração abaixo do padrão de 29s.",
                             "Confirmar se o valor é intencional (fail-fast) e se o backend responde dentro dele; timeouts curtos demais geram 504 sob carga.",
                             region, evidence={"endpoints": low_to[:200]}, gateway=gid)
                if not rest and a.get("CorsAllowCredentials") and "*" in (a.get("CorsAllowOrigins") or []):
                    self.add("APIGW.CORS_WILDCARD_CREDS", "API Gateway", label, "MEDIUM", "Configuração",
                             "CORS permite qualquer origem ('*') com credenciais.", "Restringir AllowOrigins aos domínios da aplicação.",
                             region, gateway=gid)
                for st in stages:
                    if not (st.get("accessLog") if rest else st.get("AccessLog")):
                        self.add("APIGW.NO_ACCESS_LOG", "API Gateway", f"{label}/{st.get('stageName') or st.get('StageName')}", "LOW",
                                 "Logs e monitoramento", "Stage sem access logging.", "Habilitar access logs (formato JSON) no CloudWatch.",
                                 region, gateway=gid)
                    if rest:
                        for k, ms in (st.get("methodSettings") or {}).items():
                            if ms.get("cachingEnabled") and not ms.get("cacheDataEncrypted"):
                                self.add("APIGW.CACHE_UNENCRYPTED", "API Gateway", f"{label}/{st.get('stageName')}", "LOW",
                                         "Criptografia em repouso", "Cache do stage sem criptografia.", "Habilitar cacheDataEncrypted.",
                                         region, gateway=gid)
                                break
                if public and deployed:
                    probs = []
                    if no_auth:
                        probs.append(f"{len(no_auth)}/{n_ep} endpoints sem autorização")
                    if not waf_ok:
                        probs.append("sem WAF")
                    if not doms:
                        probs.append("sem custom domain")
                    elif default_on:
                        probs.append("endpoint padrão ativo")
                    if bad_integ:
                        probs.append(f"{len(bad_integ)} integrações fora do padrão")
                    if (api_tls and "TLS_1_0" in api_tls) or any("TLS_1_0" in (x.get("policy") or "") for x in doms):
                        probs.append("TLS 1.0 aceito")
                    entradas = ([f"endpoint padrão {default_url}"] if default_on else []) + \
                               [f"domínio {x['domain']}" for x in doms]
                    reason = (f"API {kind}" + (f" {'/'.join(types)}" if rest else "") + " implantada e acessível pela internet via "
                              + " e ".join(entradas or ["endpoint público"]) + ".")
                    finding = (f"WAF: {waf_txt} · Autorização: {n_ep - len(no_auth)}/{n_ep} protegidos · "
                               f"Custom domain: {'sim' if doms else 'não'} · Resource policy: {self.gateways[gid]['resource_policy']}")
                    fix = ("Corrigir: " + "; ".join(probs) + "." if probs else "Proteções básicas presentes; revisar periodicamente.")
                    self.expose(f"API Gateway {kind}", label, region,
                                ", ".join([f"https://{x['domain']}" for x in doms] + ([default_url] if default_on else [])),
                                finding, reason, fix, "",
                                "HIGH" if (no_auth and not waf_ok) else ("MEDIUM" if probs else "LOW"), gateway=gid)

    def c_sqs(self):
        for region, d in self.each("sqs"):
            no_tls, no_dlq = [], []
            for q in d.get("queues", []):
                n = q["QueueUrl"].rsplit("/", 1)[-1]
                arn = q.get("QueueArn")
                if q.get("SqsManagedSseEnabled") != "true" and not q.get("KmsMasterKeyId"):
                    self.add("SQS.UNENCRYPTED", "SQS", n, "MEDIUM", "Criptografia em repouso",
                             "Fila sem criptografia (nem SSE-SQS nem SSE-KMS).", "Habilitar SqsManagedSseEnabled ou KMS.", region, arn)
                if public_allow(q.get("Policy")):
                    self.add("SQS.PUBLIC_POLICY", "SQS", n, "HIGH", "Exposição pública",
                             "Policy da fila permite qualquer principal sem condição.",
                             "Restringir Principal e adicionar aws:SourceArn/aws:SourceAccount.", region, arn)
                if not denies_insecure_transport(q.get("Policy")):
                    no_tls.append((n, arn, None))
                if not q.get("RedrivePolicy") and not n.lower().endswith(("dlq", "-dlq", "_dlq", "deadletter", "dead-letter")):
                    no_dlq.append((n, arn, None))
            self.add_many("SQS.NO_TLS_ENFORCE", "SQS", no_tls, "LOW", "Criptografia em trânsito",
                          "Policy não nega acesso sem TLS (aws:SecureTransport).",
                          "Adicionar Deny com aws:SecureTransport=false.", region, label="filas")
            self.add_many("SQS.NO_DLQ", "SQS", no_dlq, "LOW", "Disponibilidade e backup",
                          "Fila sem dead-letter queue (mensagens com erro se perdem ou travam o consumo).",
                          "Configurar RedrivePolicy com DLQ e alarme na DLQ.", region, label="filas")

    def c_sns(self):
        for region, d in self.each("sns"):
            subs_by_topic = defaultdict(int)
            for s in d.get("subscriptions", []):
                subs_by_topic[s.get("TopicArn")] += 1
                if s.get("Protocol") == "http":
                    self.add("SNS.HTTP_SUB", "SNS", short_arn(s.get("TopicArn")), "MEDIUM", "Criptografia em trânsito",
                             f"Assinatura HTTP (sem TLS) para {s.get('Endpoint')}.", "Trocar para endpoint HTTPS.", region,
                             s.get("TopicArn"))
            unenc, empty = [], []
            for t in d.get("topics", []):
                arn = t.get("TopicArn")
                n = short_arn(arn)
                if not t.get("KmsMasterKeyId"):
                    unenc.append((n, arn, None))
                if public_allow(t.get("Policy")):
                    self.add("SNS.PUBLIC_POLICY", "SNS", n, "HIGH", "Exposição pública",
                             "Policy do tópico permite qualquer principal sem condição.",
                             "Restringir Principal/condições (aws:SourceOwner, aws:SourceArn).", region, arn)
                if not subs_by_topic.get(arn) and str(t.get("SubscriptionsConfirmed")) == "0":
                    empty.append((n, arn, None))
            self.add_many("SNS.UNENCRYPTED", "SNS", unenc, "LOW", "Criptografia em repouso",
                          "Tópico sem criptografia KMS.", "Habilitar SSE com KMS (alias/aws/sns ou CMK).", region, label="tópicos")
            self.add_many("SNS.NO_SUBSCRIPTIONS", "SNS", empty, "LOW", "Recursos ociosos",
                          "Tópico sem assinaturas.", "Excluir se não for usado.", region, label="tópicos")

    # ------------------------------------------------------------------
    def c_kms(self):
        for region, d in self.each("kms"):
            for k in d.get("keys", []):
                kid, arn = k.get("KeyId"), k.get("Arn")
                label = (k.get("Aliases") or [kid])[0]
                if k.get("KeyState") == "Enabled" and k.get("KeySpec") == "SYMMETRIC_DEFAULT" and \
                        k.get("Origin") == "AWS_KMS" and k.get("RotationEnabled") is False:
                    self.add("KMS.NO_ROTATION", "KMS", label, "MEDIUM", "Criptografia em repouso",
                             "Rotação automática da chave KMS desabilitada.", "Habilitar rotação (período 90–2560 dias).", region, arn)
                if public_allow(k.get("Policy")):
                    self.add("KMS.PUBLIC_POLICY", "KMS", label, "HIGH", "Exposição pública",
                             "Key policy permite qualquer principal sem condição.",
                             "Restringir Principal ou adicionar kms:CallerAccount/kms:ViaService.", region, arn)
                if k.get("KeyState") == "Disabled":
                    self.add("KMS.DISABLED", "KMS", label, "LOW", "Recursos ociosos",
                             "Chave desabilitada (continua cobrando).",
                             "Agendar exclusão se não houver dados cifrados com ela (verificar CloudTrail).", region, arn)

    def c_secrets(self):
        for region, d in self.each("secrets"):
            norot, unused = [], []
            for s in d.get("secrets", []):
                if not s.get("RotationEnabled"):
                    norot.append((s.get("Name"), s.get("ARN"), {"ultima_rotacao": s.get("LastRotatedDate")}))
                la = days_since(s.get("LastAccessedDate"))
                if (la is not None and la > 90) or (la is None and (days_since(s.get("CreatedDate")) or 0) > 90):
                    unused.append((s.get("Name"), s.get("ARN"), {"ultimo_acesso_dias": la}))
            self.add_many("SM.NO_ROTATION", "Secrets Manager", norot, "MEDIUM", "Identidade e acesso",
                          "Segredo sem rotação automática.", "Configurar rotação (Lambda gerenciada para RDS/DocumentDB/Redshift).",
                          region, label="segredos")
            self.add_many("SM.UNUSED", "Secrets Manager", unused, "LOW", "Recursos ociosos",
                          "Segredo não acessado há mais de 90 dias.", "Excluir se não for usado (janela de recuperação 7–30 dias).",
                          region, label="segredos")

    # ------------------------------------------------------------------
    def c_cloudtrail(self):
        trails = {}
        for region, d in self.each("cloudtrail"):
            for t in d.get("trails", []):
                arn = t.get("TrailARN")
                if arn not in trails or not t.get("Shadow"):
                    trails[arn] = t
        if not self.raw.get("cloudtrail"):
            return
        good = [t for t in trails.values() if t.get("IsMultiRegionTrail") and (t.get("IsLogging") or t.get("Shadow"))]
        if not good:
            self.add("CT.NO_MULTIREGION", "CloudTrail", "Conta", "HIGH", "Logs e monitoramento",
                     "Não há trilha multi-região ativa registrando a conta.",
                     "Criar trilha multi-região (ou trilha da organização) com validação de integridade, KMS e bucket com Object Lock.")
        for t in trails.values():
            if t.get("Shadow"):
                continue
            n, r = t.get("Name"), t.get("HomeRegion")
            if t.get("IsLogging") is False:
                self.add("CT.NOT_LOGGING", "CloudTrail", n, "HIGH", "Logs e monitoramento",
                         "Trilha com logging PARADO.", "Reativar (start-logging) e investigar quem parou (evento StopLogging).",
                         r, t.get("TrailARN"))
            if not t.get("LogFileValidationEnabled"):
                self.add("CT.NO_VALIDATION", "CloudTrail", n, "MEDIUM", "Logs e monitoramento",
                         "Validação de integridade dos logs desabilitada.", "Habilitar LogFileValidation.", r, t.get("TrailARN"))
            if not t.get("KmsKeyId"):
                self.add("CT.NO_KMS", "CloudTrail", n, "LOW", "Criptografia em repouso",
                         "Logs da trilha sem criptografia KMS (apenas SSE-S3).", "Configurar KmsKeyId.", r, t.get("TrailARN"))
            if t.get("LatestDeliveryError"):
                self.add("CT.DELIVERY_ERROR", "CloudTrail", n, "MEDIUM", "Logs e monitoramento",
                         f"Erro de entrega dos logs: {t.get('LatestDeliveryError')}.", "Corrigir policy do bucket/KMS.", r, t.get("TrailARN"))
            if not t.get("CloudWatchLogsLogGroupArn"):
                self.add("CT.NO_CWL", "CloudTrail", n, "LOW", "Logs e monitoramento",
                         "Trilha não integrada ao CloudWatch Logs (sem alarmes de eventos críticos).",
                         "Enviar para CloudWatch Logs e criar metric filters/alarmes (CIS 4.x) ou usar EventBridge.", r, t.get("TrailARN"))

    def c_config(self):
        for region, d in self.each("config"):
            recs = d.get("recorders", [])
            st = d.get("recorder_status", [])
            if not recs or not any(s.get("recording") for s in st):
                self.add("CONFIG.DISABLED", "Config", f"Config ({region})", "MEDIUM", "Logs e monitoramento",
                         "AWS Config não está gravando nesta região (sem histórico de configuração e sem controles do Security Hub).",
                         "Habilitar o recorder (todos os recursos; globais em uma região) com delivery channel.", region)
            by_rule = defaultdict(list)
            for e in d.get("noncompliant", []):
                by_rule[e.get("rule")].append((f"{e.get('resourceType')}: {e.get('resourceId')}", None,
                                               {"anotacao": e.get("annotation")}))
            for rule, items in by_rule.items():
                if rule.startswith("securityhub-"):
                    continue  # ja vem pelo Security Hub
                svc = ARN_SERVICE.get((items[0][0].split(":")[0].replace("AWS::", "").split("::")[0] or "").lower(), "Config")
                self.add_many(f"CONFIG.{rule}", svc if svc != "Config" else "Config", items, "MEDIUM", categorize(rule),
                              f"Não conforme na regra do AWS Config '{rule}'.",
                              "Corrigir conforme a descrição da regra (ver console do Config) ou ajustar a regra se for exceção aceita.",
                              region, threshold=10, label="recursos")
        for f in self.findings:
            if f["check_id"].startswith("CONFIG.") and f["check_id"] != "CONFIG.DISABLED":
                f["source"] = "AWS Config"

    # ------------------------------------------------------------------
    def c_securityhub(self):
        seen = set()
        sev = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFORMATIONAL": "INFO"}
        has_res = self.regions_with_resources()
        for region, d in self.each("securityhub"):
            if not d.get("enabled"):
                self.add("SH.DISABLED", "Security Hub", f"Security Hub ({region})", "MEDIUM" if region in has_res else "LOW",
                         "Detecção de ameaças", "Security Hub desabilitado na região.",
                         "Habilitar Security Hub com AWS Foundational Security Best Practices e CIS (e agregação cross-region).",
                         region)
                continue
            stds = [s.get("arn", "") for s in d.get("standards", []) if s.get("status") == "READY"]
            if not any("aws-foundational-security-best-practices" in s for s in stds):
                self.add("SH.NO_FSBP", "Security Hub", f"Padrões ({region})", "LOW", "Configuração",
                         "Padrão AWS Foundational Security Best Practices não habilitado.", "Habilitar o padrão FSBP.", region)
            for f in d.get("findings", []):
                if f.get("Id") in seen:
                    continue
                seen.add(f.get("Id"))
                res = (f.get("Resources") or [{}])[0]
                rtype, rid = res.get("Type") or "", res.get("Id") or ""
                cid = f.get("ControlId") or ""
                svc = CONTROL_PREFIX.get(cid.split(".")[0]) if cid else None
                svc = svc or SH_SERVICE.get(rtype) or (rtype.replace("Aws", "", 1) if rtype else "Security Hub")
                if rtype == "AwsEc2SecurityGroup":
                    svc = "Security Group"
                prod = f.get("Product") or "Security Hub"
                if prod == "GuardDuty" or prod == "Inspector":
                    continue  # coletados diretamente das fontes
                self.add(f"SH.{cid or (f.get('GeneratorId') or '')[-40:]}", svc, short_arn(rid) or rid, sev.get(f.get("Severity"), "MEDIUM"),
                         categorize((f.get("Title") or "") + " " + (f.get("Description") or "")),
                         (f.get("Title") or "") + (f" — {f.get('Description')}" if f.get("Description") and len(f.get("Description")) < 300 else ""),
                         f.get("Remediation") or "Ver documentação do controle.",
                         res.get("Region") or region, rid if rid.startswith("arn:") else None,
                         {"controle": cid, "produto": prod}, source=f"Security Hub ({prod})" if prod != "Security Hub" else "Security Hub",
                         refs=[f.get("RemediationUrl")] if f.get("RemediationUrl") else [])

    def regions_with_resources(self):
        rs = set()
        for region, d in self.each("ec2"):
            if d.get("instances") or d.get("volumes") or len(d.get("network_interfaces", [])) > 0:
                rs.add(region)
        for name in ("rds", "lambda", "eks", "ecs", "elb"):
            for region, d in self.each(name):
                if any(v for v in d.values() if isinstance(v, list) and v):
                    rs.add(region)
        return rs

    def c_guardduty(self):
        has_res = self.regions_with_resources()
        svcmap = {"Instance": "EC2", "AccessKey": "IAM", "S3Bucket": "S3", "EKSCluster": "EKS", "KubernetesCluster": "EKS",
                  "ECSCluster": "ECS", "Container": "ECS", "RDSDBInstance": "RDS", "Lambda": "Lambda",
                  "RDSLimitlessDB": "RDS", "EbsSnapshot": "EBS", "EC2Image": "EC2"}
        for region, d in self.each("guardduty"):
            if not d.get("enabled"):
                self.add("GD.DISABLED", "GuardDuty", f"GuardDuty ({region})", "HIGH" if region in has_res else "MEDIUM",
                         "Detecção de ameaças", "GuardDuty desabilitado na região (sem detecção de ameaças; habilite inclusive em regiões não usadas).",
                         "Habilitar GuardDuty (idealmente via delegated admin na organização, auto-enable).", region)
                continue
            off = [f.get("Name") for f in d.get("features", []) if f.get("Status") != "ENABLED"]
            if off:
                self.add("GD.FEATURES_OFF", "GuardDuty", f"Proteções ({region})", "LOW", "Detecção de ameaças",
                         "Planos de proteção do GuardDuty desabilitados: " + ", ".join(off) + ".",
                         "Habilitar os planos relevantes (S3, EKS audit, Runtime Monitoring, Malware Protection, RDS, Lambda).",
                         region, evidence={"desabilitados": off})
            for f in d.get("findings", []):
                s = f.get("Severity") or 0
                sev = "CRITICAL" if s >= 9 else "HIGH" if s >= 7 else "MEDIUM" if s >= 4 else "LOW"
                res = f.get("InstanceId") or f.get("UserName") or (", ".join(f.get("Buckets") or [])) or f.get("EksCluster") or f.get("ResourceType")
                self.add(f"GD.{f.get('Type')}", svcmap.get(f.get("ResourceType"), f.get("ResourceType") or "GuardDuty"), res,
                         sev, "Detecção de ameaças", f"{f.get('Title')} — {f.get('Description')}",
                         "Investigar imediatamente (playbook de resposta a incidentes); isolar recurso/rotacionar credenciais se confirmado.",
                         region, evidence={"tipo": f.get("Type"), "ocorrencias": f.get("Count"), "atualizado": f.get("UpdatedAt")},
                         source="GuardDuty")

    def c_inspector(self):
        has_res = self.regions_with_resources()
        tmap = {"AWS_EC2_INSTANCE": "EC2", "AWS_ECR_CONTAINER_IMAGE": "ECR", "AWS_LAMBDA_FUNCTION": "Lambda",
                "AWS_ECR_REPOSITORY": "ECR", "CODE_REPOSITORY": "Código"}
        for region, d in self.each("inspector"):
            if d.get("status") not in ("ENABLED", "ENABLING"):
                self.add("INSPECTOR.DISABLED", "Inspector", f"Inspector ({region})", "MEDIUM" if region in has_res else "LOW",
                         "Vulnerabilidades (CVE)", "Amazon Inspector desabilitado: sem varredura contínua de CVEs em EC2, ECR e Lambda.",
                         "Habilitar Inspector (EC2, ECR, Lambda e Lambda code).", region)
                continue
            rs = d.get("resourceState") or {}
            off = [k for k, v in rs.items() if isinstance(v, dict) and v.get("status") not in ("ENABLED", "ENABLING")]
            if off:
                self.add("INSPECTOR.PARTIAL", "Inspector", f"Inspector ({region})", "LOW", "Vulnerabilidades (CVE)",
                         "Tipos de varredura desabilitados: " + ", ".join(off) + ".", "Habilitar todos os tipos aplicáveis.", region)
            minor = defaultdict(list)
            for f in d.get("findings", []):
                r = (f.get("resources") or [{}])[0]
                svc = tmap.get(r.get("type"), "Inspector")
                rid = short_arn(r.get("id")) or r.get("id")
                sev = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}.get(f.get("severity"), "MEDIUM")
                pk = (f.get("packages") or [{}])[0]
                if sev in ("CRITICAL", "HIGH") or f.get("exploitAvailable") == "YES":
                    fix = f"Atualizar {pk.get('name')} de {pk.get('version')} para {pk.get('fixedInVersion')}." if pk.get("fixedInVersion") \
                        else (f.get("remediation") or "Aplicar a correção do fornecedor; sem versão corrigida, mitigar (isolamento/WAF).")
                    self.add(f"INSPECTOR.{f.get('cve') or f.get('type')}", svc, rid, sev, "Vulnerabilidades (CVE)",
                             ((f.get("title") or "") if (f.get("cve") and (f.get("title") or "").startswith(f.get("cve"))) else f"{f.get('cve') or ''} {f.get('title') or ''}".strip())
                             + (" — EXPLOIT PÚBLICO DISPONÍVEL" if f.get("exploitAvailable") == "YES" else ""),
                             fix, region, r.get("id"),
                             {"score": f.get("score"), "epss": f.get("epss"), "exploit": f.get("exploitAvailable"),
                              "fix": f.get("fixAvailable"), "pacotes": f.get("packages")},
                             source="Inspector", refs=[f"https://nvd.nist.gov/vuln/detail/{f.get('cve')}"] if f.get("cve") else [])
                else:
                    minor[(svc, rid, r.get("id"))].append(f.get("cve") or f.get("title"))
            for (svc, rid, arn), cves in minor.items():
                self.add("INSPECTOR.MINOR_CVES", svc, rid, "LOW", "Vulnerabilidades (CVE)",
                         f"{len(cves)} vulnerabilidade(s) de severidade média/baixa.",
                         "Atualizar pacotes/imagem base no próximo ciclo de patch.", region, arn, {"cves": cves[:50]},
                         source="Inspector")
            inactive = [(f"{c.get('type')}: {short_arn(c.get('id'))}", c.get("id"), {"motivo": c.get("reason")})
                        for c in d.get("coverage", []) if c.get("status") == "INACTIVE"]
            self.add_many("INSPECTOR.NOT_SCANNED", "Inspector", inactive, "LOW", "Vulnerabilidades (CVE)",
                          "Recurso não está sendo varrido pelo Inspector (ex.: EC2 sem SSM, imagem antiga, runtime não suportado).",
                          "Corrigir o motivo indicado (SSM Agent, scan mode agentless, re-scan duration).", region, label="recursos")

    def c_access_analyzer(self):
        has_res = self.regions_with_resources()
        for region, d in self.each("access_analyzer"):
            active = [a for a in d.get("analyzers", []) if a.get("status") == "ACTIVE"]
            if not any(a.get("type") in ("ACCOUNT", "ORGANIZATION") for a in active):
                self.add("AA.DISABLED", "IAM Access Analyzer", f"Access Analyzer ({region})", "MEDIUM" if region in has_res else "LOW",
                         "Identidade e acesso", "Nenhum analisador de acesso externo ativo na região.",
                         "Criar analisador (ACCOUNT ou ORGANIZATION) em todas as regiões; considerar o de acesso não utilizado.", region)
            for f in d.get("external", []):
                rt = f.get("resourceType") or ""
                svc = SH_SERVICE.get("Aws" + rt.replace("AWS::", "").replace("::", ""), rt.replace("AWS::", "").split("::")[0])
                sev = ("CRITICAL" if "S3" in rt else "HIGH") if f.get("isPublic") else "MEDIUM"
                self.add("AA.EXTERNAL", svc, short_arn(f.get("resource")), sev, "Exposição pública" if f.get("isPublic") else "Identidade e acesso",
                         ("Acesso PÚBLICO" if f.get("isPublic") else "Acesso externo à conta/organização") +
                         f" via policy de recurso: {json.dumps(f.get('principal'))[:200]} ações {', '.join((f.get('action') or [])[:5])}.",
                         "Validar se é intencional; caso contrário, restringir a resource policy e arquivar o achado.",
                         region, f.get("resource"), {"condicao": f.get("condition")}, source="IAM Access Analyzer")
            items = [(f"{f.get('findingType')}: {short_arn(f.get('resource'))}", f.get("resource"), None) for f in d.get("unused", [])]
            self.add_many("AA.UNUSED", "IAM", items, "LOW", "Recursos ociosos",
                          "Acesso/credencial/permissão não utilizada identificada pelo Access Analyzer.",
                          "Remover roles, chaves, senhas e permissões não utilizadas.", region, threshold=20, label="itens")
            for f in self.findings:
                if f["check_id"] == "AA.UNUSED":
                    f["source"] = "IAM Access Analyzer"

    def c_detect_misc(self):
        buckets_regions = {b.get("Region") for b in self.g("s3").get("buckets", [])}
        for region, d in self.each("detect_misc"):
            if d.get("macie") != "ENABLED" and region in buckets_regions:
                self.add("MACIE.DISABLED", "Macie", f"Macie ({region})", "LOW", "Detecção de ameaças",
                         "Amazon Macie não habilitado em região com buckets S3 (sem descoberta de dados sensíveis/PII).",
                         "Habilitar Macie com automated sensitive data discovery.", region)
            for g in d.get("macie_findings_by_severity", []) or []:
                if g.get("groupKey") in ("High", "Medium") and g.get("count"):
                    self.add("MACIE.FINDINGS", "Macie", f"{g.get('count')} achados {g.get('groupKey')}",
                             "HIGH" if g.get("groupKey") == "High" else "MEDIUM", "Exposição pública",
                             f"Macie reporta {g.get('count')} achado(s) de severidade {g.get('groupKey')} (dados sensíveis/políticas).",
                             "Revisar no console do Macie e corrigir os buckets afetados.", region, source="Macie")

    def c_backup(self):
        stateful = set()
        for name, keys in (("rds", ("instances", "clusters")), ("efs", ("file_systems",)), ("dynamodb", ("tables",)),
                           ("ec2", ("instances",))):
            for region, d in self.each(name):
                if any(d.get(k) for k in keys):
                    stateful.add(region)
        for region, d in self.each("backup"):
            if region in stateful and not d.get("plans"):
                self.add("BACKUP.NO_PLANS", "Backup", f"AWS Backup ({region})", "MEDIUM", "Disponibilidade e backup",
                         "Região com recursos com estado e nenhum plano do AWS Backup.",
                         "Criar plano centralizado (diário/mensal), cópia cross-region/cross-account e vault lock.", region)
            for v in d.get("vaults", []):
                if (v.get("NumberOfRecoveryPoints") or 0) > 0 and not v.get("Locked"):
                    self.add("BACKUP.VAULT_NOT_LOCKED", "Backup", v.get("BackupVaultName"), "LOW", "Disponibilidade e backup",
                             "Backup vault sem Vault Lock (backups podem ser apagados por credencial comprometida/ransomware).",
                             "Habilitar Vault Lock (modo governance → compliance) e/ou logically air-gapped vault.", region)

    def c_dynamodb(self):
        for region, d in self.each("dynamodb"):
            for t in d.get("tables", []):
                n, arn = t.get("TableName"), t.get("TableArn")
                if t.get("PITR") != "ENABLED":
                    self.add("DDB.NO_PITR", "DynamoDB", n, "MEDIUM", "Disponibilidade e backup",
                             "Point-in-time recovery desabilitado.", "Habilitar PITR (restauração para qualquer segundo nos últimos 35 dias).",
                             region, arn)
                if not t.get("DeletionProtectionEnabled"):
                    self.add("DDB.NO_DELETION_PROTECTION", "DynamoDB", n, "LOW", "Disponibilidade e backup",
                             "Deletion protection desabilitado.", "Habilitar DeletionProtectionEnabled.", region, arn)

    def c_efs(self):
        for region, d in self.each("efs"):
            for f in d.get("file_systems", []):
                n, arn = f.get("FileSystemId"), f.get("Arn")
                if not f.get("Encrypted"):
                    self.add("EFS.UNENCRYPTED", "EFS", n, "HIGH", "Criptografia em repouso",
                             "Sistema de arquivos sem criptografia em repouso.", "Criar novo EFS criptografado e migrar (DataSync).",
                             region, arn)
                if f.get("Backup") != "ENABLED":
                    self.add("EFS.NO_BACKUP", "EFS", n, "MEDIUM", "Disponibilidade e backup",
                             "Backup automático desabilitado.", "Habilitar backup policy ou incluir no AWS Backup.", region, arn)
                if f.get("OneZone"):
                    self.add("EFS.ONE_ZONE", "EFS", n, "MEDIUM", "Disponibilidade e backup",
                             "EFS One Zone (dados em uma única AZ).", "Usar EFS Regional para dados de produção.", region, arn)
                if not denies_insecure_transport(f.get("Policy")):
                    self.add("EFS.NO_TLS_ENFORCE", "EFS", n, "MEDIUM", "Criptografia em trânsito",
                             "File system policy não exige TLS (montagens NFS sem criptografia em trânsito são aceitas).",
                             "Adicionar policy Deny com aws:SecureTransport=false e montar com -o tls (amazon-efs-utils).", region, arn)
                if not f.get("MountTargets"):
                    self.add("EFS.NO_MOUNT_TARGETS", "EFS", n, "LOW", "Recursos ociosos",
                             "EFS sem mount targets (provavelmente não usado).", "Excluir se não for usado.", region, arn)

    def c_logs(self):
        for region, d in self.each("logs"):
            nr = [(g["name"], None, {"bytes": g.get("storedBytes")}) for g in d.get("log_groups", []) if not g.get("retention")]
            self.add_many("LOGS.NO_RETENTION", "CloudWatch Logs", nr, "LOW", "Logs e monitoramento",
                          "Log group sem retenção definida (guarda para sempre: custo e dados sensíveis indefinidamente).",
                          "Definir retenção conforme política (ex.: 90–400 dias) e exportar para S3/Glacier se necessário.",
                          region, threshold=5, label="log groups")

    def c_data_misc(self):
        for region, d in self.each("data_misc"):
            for c in d.get("redshift", []):
                n = c.get("ClusterIdentifier")
                if c.get("PubliclyAccessible"):
                    self.add("RS.PUBLIC", "Redshift", n, "HIGH", "Exposição pública", "Cluster Redshift publicamente acessível.",
                             "Desabilitar acesso público.", region)
                    self.expose("Redshift público", n, region, "", "PubliclyAccessible=true" + ("" if str(c.get("RequireSSL")).lower() == "true" else " · SSL não obrigatório"),
                                "Cluster Redshift com acesso público habilitado (IP público).",
                                "Desabilitar PubliclyAccessible e acessar via VPC/endpoint privado.", "", "HIGH")
                if not c.get("Encrypted"):
                    self.add("RS.UNENCRYPTED", "Redshift", n, "HIGH", "Criptografia em repouso", "Cluster sem criptografia.",
                             "Habilitar criptografia KMS (modify-cluster --encrypted).", region)
                if str(c.get("RequireSSL")).lower() != "true":
                    self.add("RS.NO_SSL", "Redshift", n, "MEDIUM", "Criptografia em trânsito", "require_ssl desabilitado.",
                             "Definir require_ssl=true no parameter group.", region)
                if (c.get("AutomatedSnapshotRetentionPeriod") or 0) < 7:
                    self.add("RS.BACKUP_LOW", "Redshift", n, "LOW", "Disponibilidade e backup",
                             "Retenção de snapshots automáticos < 7 dias.", "Aumentar a retenção.", region)
                self.ver("Redshift", n, region, "engine", c.get("ClusterVersion"), None, "verificar")
            for s in d.get("kinesis", []):
                if s.get("EncryptionType") in (None, "NONE"):
                    self.add("KINESIS.UNENCRYPTED", "Kinesis", s.get("StreamName"), "MEDIUM", "Criptografia em repouso",
                             "Stream sem criptografia server-side.", "Habilitar SSE com KMS.", region)
            for m in d.get("msk", []):
                n = m.get("ClusterName")
                if m.get("Type") == "SERVERLESS":
                    continue
                if m.get("ClientBroker") in ("PLAINTEXT", "TLS_PLAINTEXT"):
                    self.add("MSK.PLAINTEXT", "MSK", n, "HIGH" if m.get("ClientBroker") == "PLAINTEXT" else "MEDIUM",
                             "Criptografia em trânsito", f"Tráfego cliente-broker permite texto claro ({m.get('ClientBroker')}).",
                             "Definir ClientBroker=TLS.", region, m.get("ClusterArn"))
                if m.get("InCluster") is False:
                    self.add("MSK.INCLUSTER_PLAINTEXT", "MSK", n, "MEDIUM", "Criptografia em trânsito",
                             "Tráfego entre brokers sem criptografia.", "Recriar com InCluster=true.", region, m.get("ClusterArn"))
                if m.get("PublicAccess") not in (None, "DISABLED"):
                    self.add("MSK.PUBLIC", "MSK", n, "HIGH", "Exposição pública", "Cluster MSK com acesso público.",
                             "Desabilitar acesso público.", region, m.get("ClusterArn"))
                    self.expose("MSK público", n, region, "", f"PublicAccess={m.get('PublicAccess')}" + (" · sem autenticação" if m.get("Unauthenticated") else ""),
                                "Brokers Kafka com acesso público habilitado.", "Desabilitar acesso público; usar PrivateLink/VPC peering.", "", "HIGH")
                if m.get("Unauthenticated"):
                    self.add("MSK.UNAUTH", "MSK", n, "HIGH", "Identidade e acesso", "Acesso não autenticado habilitado.",
                             "Usar IAM, SASL/SCRAM ou mTLS e desabilitar unauthenticated.", region, m.get("ClusterArn"))
                if (m.get("Brokers") or 0) < 3:
                    self.add("MSK.FEW_BROKERS", "MSK", n, "MEDIUM", "Disponibilidade e backup", "Menos de 3 brokers.",
                             "Usar 3 AZs / múltiplos de 3 brokers e replication factor 3.", region, m.get("ClusterArn"))
                tv = [t for cv in m.get("CompatibleVersions", []) for t in cv.get("TargetVersions", [])]
                self.ver("MSK", n, region, "Kafka", m.get("KafkaVersion"), vmax(tv), "upgrade disponível" if tv else "ok")
            for b in d.get("mq", []):
                n = b.get("BrokerName")
                if b.get("PubliclyAccessible"):
                    self.add("MQ.PUBLIC", "Amazon MQ", n, "HIGH", "Exposição pública", "Broker publicamente acessível.",
                             "Recriar o broker privado em VPC.", region, b.get("BrokerArn"))
                    self.expose("Amazon MQ público", n, region, "", "PubliclyAccessible=true",
                                "Broker de mensageria com endpoint público.", "Recriar o broker em sub-redes privadas (não é alterável in-place).", "", "HIGH")
                if b.get("DeploymentMode") == "SINGLE_INSTANCE":
                    self.add("MQ.SINGLE", "Amazon MQ", n, "MEDIUM", "Disponibilidade e backup", "Broker em instância única.",
                             "Usar ACTIVE_STANDBY_MULTI_AZ ou CLUSTER_MULTI_AZ.", region, b.get("BrokerArn"))
                if not b.get("AutoMinorVersionUpgrade"):
                    self.add("MQ.NO_AUTO_MINOR", "Amazon MQ", n, "LOW", "Versões e EOL", "Auto minor upgrade desabilitado.",
                             "Habilitar AutoMinorVersionUpgrade.", region, b.get("BrokerArn"))
                self.ver("Amazon MQ", n, region, b.get("EngineType"), b.get("EngineVersion"), None, "verificar")
            ge = d.get("glue_catalog_encryption") or {}
            if ge:
                if dig(ge, "EncryptionAtRest.CatalogEncryptionMode") == "DISABLED":
                    self.add("GLUE.CATALOG_UNENCRYPTED", "Glue", f"Data Catalog ({region})", "LOW", "Criptografia em repouso",
                             "Glue Data Catalog sem criptografia.", "Habilitar criptografia do catálogo com KMS.", region)
                if dig(ge, "ConnectionPasswordEncryption.ReturnConnectionPasswordEncrypted") is False:
                    self.add("GLUE.CONN_PWD", "Glue", f"Data Catalog ({region})", "MEDIUM", "Criptografia em repouso",
                             "Senhas de conexões do Glue não são criptografadas.", "Habilitar ConnectionPasswordEncryption.", region)
            if d.get("emr_block_public_access") is False:
                self.add("EMR.NO_BPA", "EMR", f"EMR ({region})", "MEDIUM", "Exposição pública",
                         "EMR Block Public Access desabilitado.", "Habilitar block public access do EMR.", region)

    def c_app_misc(self):
        for region, d in self.each("app_misc"):
            for p in d.get("codebuild", []):
                sus = [v["name"] for v in p.get("envVars", []) if v.get("type") == "PLAINTEXT" and SECRET_RE.search(v.get("name") or "")]
                if sus:
                    self.add("CB.PLAINTEXT_SECRET", "CodeBuild", p.get("name"), "HIGH", "Identidade e acesso",
                             f"Variáveis PLAINTEXT com nome de segredo: {', '.join(sus[:6])}.",
                             "Usar type PARAMETER_STORE/SECRETS_MANAGER.", region)
                if p.get("privilegedMode"):
                    self.add("CB.PRIVILEGED", "CodeBuild", p.get("name"), "MEDIUM", "Configuração",
                             "Projeto em privileged mode (necessário para docker build, mas amplia impacto de supply chain).",
                             "Restringir a projetos que constroem imagens; considerar Kaniko/buildx rootless.", region)
            for n in d.get("sagemaker_notebooks", []):
                nn = n.get("NotebookInstanceName")
                if n.get("DirectInternetAccess") == "Enabled":
                    self.add("SM.NB_INTERNET", "SageMaker", nn, "MEDIUM", "Exposição pública",
                             "Notebook com acesso direto à internet.", "Desabilitar e usar VPC com endpoints.", region)
                if n.get("RootAccess") == "Enabled":
                    self.add("SM.NB_ROOT", "SageMaker", nn, "LOW", "Identidade e acesso", "Usuários com root no notebook.",
                             "Desabilitar RootAccess.", region)
                if (n.get("PlatformIdentifier") or "").startswith(("notebook-al1", "notebook-al2-v1")):
                    self.add("SM.NB_PLATFORM", "SageMaker", nn, "MEDIUM", "Versões e EOL",
                             f"Plataforma {n.get('PlatformIdentifier')} legada.", "Migrar para notebook-al2023.", region)
            for p in d.get("cognito_pools", []):
                if p.get("Mfa") == "OFF":
                    self.add("COGNITO.NO_MFA", "Cognito", p.get("Name"), "MEDIUM", "Identidade e acesso",
                             "User pool com MFA desligado.", "Habilitar MFA (OPTIONAL ou ON) com TOTP/WebAuthn.", region)
                if p.get("AdvancedSecurity") in (None, "OFF"):
                    self.add("COGNITO.NO_THREAT_PROTECTION", "Cognito", p.get("Name"), "LOW", "Detecção de ameaças",
                             "Threat protection (advanced security) desligado.", "Habilitar em modo ENFORCED (plano Plus).", region)
            for e in d.get("beanstalk", []):
                self.ver("Elastic Beanstalk", e.get("EnvironmentName"), region, "plataforma",
                         e.get("SolutionStackName") or short_arn(e.get("PlatformArn")), None, "verificar")
            for a in d.get("asgs", []):
                if len(a.get("AvailabilityZones") or []) < 2:
                    self.add("ASG.SINGLE_AZ", "Auto Scaling", a.get("AutoScalingGroupName"), "MEDIUM", "Disponibilidade e backup",
                             "Auto Scaling group em uma única AZ.", "Configurar sub-redes em 2+ AZs.", region)
                if a.get("LaunchConfigurationName"):
                    self.add("ASG.LAUNCH_CONFIG", "Auto Scaling", a.get("AutoScalingGroupName"), "LOW", "Versões e EOL",
                             "Usa launch configuration (descontinuada; sem novos tipos de instância/recursos).",
                             "Migrar para launch template com IMDSv2 obrigatório.", region)
            for lc in d.get("launch_configurations", []):
                if lc.get("HttpTokens") in (None, "optional"):
                    self.add("ASG.LC_IMDSV1", "Auto Scaling", lc.get("Name"), "MEDIUM", "Configuração",
                             "Launch configuration permite IMDSv1.", "Migrar para launch template com HttpTokens=required.", region)
            for s in d.get("transfer_servers", []):
                if s.get("EndpointType") in ("PUBLIC", None):
                    self.expose("Transfer Family", s.get("ServerId"), region, "", "Protocolos: " + ", ".join(s.get("Protocols") or [])
                                + f" · política {s.get('SecurityPolicyName')}",
                                "Servidor SFTP/FTP com endpoint público.",
                                "Restringir por IP (endpoint VPC com Elastic IP e SG), remover FTP e usar política de segurança recente.",
                                "", "HIGH" if "FTP" in (s.get("Protocols") or []) else "MEDIUM")
                if "FTP" in (s.get("Protocols") or []):
                    self.add("TRANSFER.FTP", "Transfer Family", s.get("ServerId"), "HIGH", "Criptografia em trânsito",
                             "Servidor aceita FTP (credenciais e dados em texto claro).", "Usar apenas SFTP/FTPS.", region, s.get("Arn"))
                pol = s.get("SecurityPolicyName") or ""
                if "PQ" not in pol:
                    self.add("TRANSFER.NO_PQ", "Transfer Family", s.get("ServerId"), "LOW", "Criptografia pós-quântica",
                             f"Política {pol or 'padrão'} sem troca de chaves híbrida pós-quântica no SSH.",
                             "Avaliar as políticas de segurança com 'PQ' no nome (ML-KEM) suportadas pelo Transfer Family.",
                             region, s.get("Arn"))
                if re.search(r"2018|2020", pol):
                    self.add("TRANSFER.OLD_POLICY", "Transfer Family", s.get("ServerId"), "MEDIUM", "Criptografia em trânsito",
                             f"Security policy antiga ({pol}).", "Atualizar para a política mais recente (2024+ ou FIPS/PQ).", region)

    def c_global_tools(self):
        d = self.g("global_tools")
        if not d:
            return
        ta = d.get("trusted_advisor") or {}
        if not ta.get("available"):
            self.add("TA.UNAVAILABLE", "Trusted Advisor", "Trusted Advisor", "INFO", "Configuração",
                     "Trusted Advisor completo indisponível (requer plano de suporte Business/Enterprise ou permissão).",
                     "Usar os controles do Security Hub como alternativa; ou contratar Business Support.")
        for r in ta.get("recommendations", []):
            pillars = [p.lower() for p in (r.get("pillars") or [])]
            st = r.get("status")
            if "security" in pillars:
                sev, cat = ("HIGH" if st == "error" else "MEDIUM"), categorize(r.get("name"))
            elif "fault_tolerance" in pillars:
                sev, cat = ("MEDIUM" if st == "error" else "LOW"), "Disponibilidade e backup"
            elif "cost_optimizing" in pillars:
                sev, cat = "LOW", "Recursos ociosos"
            else:
                sev, cat = "LOW", categorize(r.get("name"))
            items = [(f"{x.get('id')}", None, {"regiao": x.get("region"), "status": x.get("status")})
                     for x in r.get("resources", []) if x.get("status") in ("warning", "error", None)]
            if not items:
                items = [(r.get("name"), None, None)]
            before = len(self.findings)
            self.add_many("TA." + re.sub(r"\W+", "_", r.get("name") or "")[:40], "Trusted Advisor", items, sev, cat,
                          f"Trusted Advisor: {r.get('name')}", "Ver recomendação no console do Trusted Advisor.",
                          threshold=10, label="recursos")
            for f in self.findings[before:]:
                f["source"] = "Trusted Advisor"
        h = d.get("health") or {}
        for e in h.get("events", []):
            cat = e.get("eventTypeCategory")
            sev = "MEDIUM" if cat in ("scheduledChange", "issue") else "LOW"
            self.add("HEALTH." + (e.get("eventTypeCode") or ""), e.get("service") or "AWS Health", e.get("eventTypeCode"), sev,
                     "Versões e EOL" if cat == "scheduledChange" else "Disponibilidade e backup",
                     f"Evento AWS Health ({cat}) {e.get('statusCode')}: {e.get('eventTypeCode')}.",
                     "Ver detalhes e recursos afetados no AWS Health Dashboard e agir antes da data.",
                     e.get("region") or "global", e.get("arn"), {"inicio": e.get("startTime")}, source="AWS Health")

    def c_wellarchitected(self):
        any_wl = False
        for region, d in self.each("wellarchitected"):
            for w in d.get("workloads", []):
                any_wl = True
                for i in w.get("Improvements", []):
                    self.add(f"WA.{i.get('QuestionId')}", "Well-Architected Tool", w.get("WorkloadName"),
                             "HIGH" if i.get("Risk") == "HIGH" else "MEDIUM", "Well-Architected",
                             f"[{i.get('PillarId')}] {i.get('QuestionTitle')} — risco {i.get('Risk')} na lente {i.get('lens')}.",
                             f"Seguir o plano de melhoria: {i.get('ImprovementPlanUrl') or 'ver no WA Tool'}",
                             region, source="Well-Architected Tool")
        if self.raw.get("wellarchitected") and not any_wl:
            self.add("WA.NO_WORKLOADS", "Well-Architected Tool", "WA Tool", "INFO", "Well-Architected",
                     "Nenhum workload revisado no Well-Architected Tool nesta conta.",
                     "Registrar os workloads críticos e fazer a revisão (lentes Security/Reliability); este relatório já mapeia achados por pilar.")

    def c_pqc_inventory(self):
        algs = Counter()
        for region, d in self.each("acm"):
            for c in d.get("certificates", []):
                if c.get("Status") == "ISSUED":
                    algs[c.get("KeyAlgorithm") or "?"] += 1
        if algs:
            self.add("PQC.CERT_INVENTORY", "ACM", f"{sum(algs.values())} certificados", "INFO", "Criptografia pós-quântica",
                     "Inventário: todos os certificados usam assinaturas clássicas (" +
                     ", ".join(f"{k}: {v}" for k, v in algs.items()) + "), vulneráveis a um computador quântico relevante.",
                     "Sem ação imediata para TLS público (navegadores ainda não aceitam certificados ML-DSA). "
                     "Priorizar troca de chaves híbrida (ML-KEM) nos listeners e, para PKI interna/assinatura de código de longa duração, "
                     "avaliar AWS Private CA e KMS com ML-DSA.", evidence=dict(algs))
        asym = []
        for region, d in self.each("kms"):
            for k in d.get("keys", []):
                spec = k.get("KeySpec") or ""
                if spec.startswith(("RSA", "ECC")) and k.get("KeyState") == "Enabled":
                    asym.append(((k.get("Aliases") or [k.get("KeyId")])[0], k.get("Arn"), {"spec": spec, "uso": k.get("KeyUsage"), "regiao": region}))
        self.add_many("PQC.KMS_ASYMMETRIC", "KMS", asym, "INFO", "Criptografia pós-quântica",
                      "Chave KMS assimétrica clássica (RSA/ECC) — quebrável por algoritmo de Shor no futuro.",
                      "Para assinaturas de longa duração (firmware, código, documentos), planejar migração para chaves ML-DSA no KMS. "
                      "Chaves simétricas AES-256 não precisam de troca.", threshold=10, label="chaves")

    # ------------------------------------------------------------------
    def mark_duplicates(self):
        def norm(x):
            x = (x or "").lower().strip()
            return short_arn(x.split(" ")[0]) if x else ""
        internal = defaultdict(list)
        for f in self.findings:
            if f["source"] == "Regra interna":
                for k in {norm(f["resource_arn"]), norm(f["resource"])} - {""}:
                    internal[k].append(f)
        for f in self.findings:
            if f["source"].startswith(("Security Hub", "AWS Config", "IAM Access Analyzer", "Trusted Advisor")):
                for k in {norm(f["resource_arn"]), norm(f["resource"]), norm((f["resource"] or "").split(": ")[-1])} - {""}:
                    same = [x for x in internal.get(k, []) if x["category"] == f["category"]]
                    if same:
                        f["duplicate_of"] = same[0]["id"]
                        break

    # ------------------------------------------------------------------
    # Caminhos de ataque deterministicos (padroes conhecidos). A etapa 3 (IA) complementa com cenarios contextuais.
    # ------------------------------------------------------------------
    def attack_paths_rules(self):
        F = [f for f in self.findings if not f.get("duplicate_of")]
        by = defaultdict(list)
        for f in F:
            by[f["check_id"]].append(f)

        def comp(f, fix=None):
            return {"resource": f["resource"], "service": f["service"], "issue": f["problem"][:220],
                    "fix": fix or f["remediation"][:260], "finding_id": f["id"], "severity": f["severity"]}
        paths = []
        # 1) Instancia publica + porta aberta + IMDSv1 -> credenciais da role
        exp_ec2 = {e["resource"]: e for e in self.exposure if e["type"] == "EC2 com IP público" and e.get("severity") == "HIGH"}
        for f in by.get("EC2.IMDSV1", []):
            e = exp_ec2.get(f["resource"])
            if not e:
                continue
            iid = f["resource"].split(" ")[0]
            sgs = [x for x in by.get("SG.OPEN_ADMIN", []) + by.get("SG.OPEN_ALL", []) + by.get("SG.OPEN_DATA", [])
                   if x["resource"].split(" ")[0] in e.get("note", "")]
            gd = [x for x in F if x["source"] == "GuardDuty" and iid in str(x["resource"])]
            role = ""
            for region, d in self.each("ec2"):
                for i in d.get("instances", []):
                    if i.get("InstanceId") == iid:
                        role = dig(i, "IamInstanceProfile.Arn") or ""
            comps = [comp(x) for x in sgs] + [comp(f)] + [comp(x, "Investigar o alerta; isolar a instância se confirmado.") for x in gd[:3]]
            paths.append({
                "pattern": "corr.public_instance",  # v6: agrupa caminhos da mesma regra
                "title": f"Instância pública {iid}: acesso inicial e roubo de credenciais via IMDSv1",
                "severity": "CRITICAL" if gd or sgs else "HIGH", "likelihood": "Alta" if gd else "Média",
                "impact": "Alto" if role else "Médio",
                "narrative": f"A instância {f['resource']} tem IP público ({e['endpoint']}) com portas liberadas para a internet e aceita IMDSv1. "
                             "Quem obtiver execução de código ou SSRF na máquina lê as credenciais temporárias da role pelo metadata service."
                             + (" O GuardDuty já registra atividade suspeita nela." if gd else ""),
                "analysis": "Cruzamos a superfície exposta (instância com IP público e SG aberto para 0.0.0.0/0) com a configuração de metadata "
                            "(HttpTokens=optional) e com os achados do GuardDuty para o mesmo recurso.",
                "evidence": [f"raw/ec2.json → {iid}: PublicIpAddress={e['endpoint']}, MetadataOptions.HttpTokens=optional",
                             f"Security groups: {e.get('note')} — {e.get('finding')}"]
                            + ([f"IamInstanceProfile: {role}"] if role else ["Sem instance profile (impacto limitado à máquina)"])
                            + [f"GuardDuty: {x['problem'][:120]}" for x in gd[:3]],
                "steps": [f"Atacante alcança {e['endpoint']} pelas portas abertas ({e.get('finding')})",
                          "Obtém execução de código/SSRF (força bruta, exploit ou aplicação vulnerável)",
                          "Consulta http://169.254.169.254/latest/meta-data/iam/security-credentials/ (IMDSv1, sem token)",
                          "Usa as credenciais da role fora da AWS" + (f" ({role.split('/')[-1]})" if role else "")],
                "components": comps,
                "mitigations": ["Fechar as portas administrativas para 0.0.0.0/0 (usar SSM Session Manager)",
                                "Exigir IMDSv2 (HttpTokens=required) e hop limit 1",
                                "Reduzir permissões da role da instância"],
                "origin": "Regra interna"})
        # 2) OIDC GitHub sem sub
        for f in by.get("IAM.GITHUB_OIDC_NO_SUB", []) + by.get("IAM.GITHUB_OIDC_WILDCARD", []):
            adm = [x for x in by.get("IAM.ROLE_ADMIN_EXTERNAL", []) if x["resource"] == f["resource"]]
            paths.append({
                "pattern": "corr.supply_chain",  # v6: agrupa caminhos da mesma regra
                "title": f"Supply chain: qualquer repositório do GitHub assume a role {f['resource']}",
                "severity": "CRITICAL", "likelihood": "Média", "impact": "Total" if adm else "Alto",
                "narrative": "A trust policy confia no provedor OIDC do GitHub Actions sem restringir o 'sub' (organização/repositório/branch). "
                             "Um workflow em qualquer repositório público pode pedir um token e assumir a role.",
                "analysis": "Lemos as trust policies de todas as roles (get-account-authorization-details) e verificamos condições do "
                            "federated principal token.actions.githubusercontent.com; cruzamos com as permissões anexadas à role.",
                "evidence": [f"Trust policy de {f['resource']}: condição {json.dumps(f.get('evidence'))[:160]}"]
                            + (["Role possui privilégio administrativo"] if adm else []),
                "steps": ["Atacante cria um repositório e um workflow com permissions: id-token: write",
                          f"Chama sts:AssumeRoleWithWebIdentity na role {f['resource']}",
                          "Recebe credenciais com as permissões da role" + (" (administrador da conta)" if adm else "")],
                "components": [comp(f)] + [comp(x) for x in adm],
                "mitigations": ["Adicionar StringLike token.actions.githubusercontent.com:sub = repo:ORG/REPO:ref:refs/heads/main",
                                "Exigir aud = sts.amazonaws.com", "Aplicar menor privilégio na role de deploy"],
                "origin": "Regra interna"})
        # 3) Dados expostos publicamente
        data = by.get("RDS.PUBLIC", []) + by.get("RDS.SNAPSHOT_PUBLIC", []) + by.get("EBS.SNAPSHOT_PUBLIC", []) + \
            by.get("S3.PUBLIC_POLICY", []) + by.get("S3.PUBLIC_ACL", []) + by.get("OS.PUBLIC", []) + by.get("RS.PUBLIC", [])
        data = [x for x in data if x["severity"] in ("CRITICAL", "HIGH")]
        if data:
            paths.append({
                "pattern": "corr.exfil",  # v6: agrupa caminhos da mesma regra
                "title": f"Exfiltração direta de dados: {len(data)} repositório(s) de dados acessível(is) da internet",
                "severity": "CRITICAL" if any(x["severity"] == "CRITICAL" for x in data) else "HIGH",
                "likelihood": "Alta", "impact": "Alto",
                "narrative": "Bancos, snapshots, buckets ou domínios de busca estão acessíveis sem passar por nenhuma camada de aplicação. "
                             "Snapshots públicos podem ser restaurados em qualquer conta AWS; bancos públicos com SG aberto recebem força bruta.",
                "analysis": "Agrupamos os achados de exposição de dados (atributos de restore 'all', PubliclyAccessible, policies com Principal '*', "
                            "ACLs AllUsers e access policies abertas) e cruzamos com os SGs abertos.",
                "evidence": [f"{x['service']} {x['resource']}: {x['problem'][:110]}" for x in data[:12]],
                "steps": ["Varredura automática encontra o recurso (scanners procuram snapshots/buckets públicos continuamente)",
                          "Restaura o snapshot na própria conta / lê o bucket / tenta credenciais no banco",
                          "Copia os dados para fora sem deixar rastro na sua conta (no caso de snapshots)"],
                "components": [comp(x) for x in data[:30]],
                "mitigations": ["Remover acesso público de todos os itens listados hoje", "Habilitar Block Public Access (S3, EBS snapshots, AMIs)",
                                "Mover bancos para sub-redes privadas"],
                "origin": "Regra interna"})
        # 4) API Gateway sem autenticacao ate o backend
        for g in self.gateways.values():
            if not g["deployed"] or "PRIVATE" in (g.get("types") or []):
                continue
            noauth = [e for e in g["endpoints"] if not e["protected"]]
            risky = [e for e in noauth if not e["integration_ok"]]
            no_waf = not str(g["waf"]).startswith(("Sim", "Via"))
            if not noauth or (not risky and not no_waf):
                continue
            fs = [f for f in F if f.get("gateway") == g["id"] and f["check_id"] != "APIGW.INVENTORY"]
            entry = ([x["domain"] for x in g["custom_domains"]] + ([g["default_endpoint"]] if g["default_endpoint"] else []))
            paths.append({
                "pattern": "corr.api",  # v6: agrupa caminhos da mesma regra
                "title": f"API {g['name']}: endpoints sem autenticação até o backend" + (" pela internet" if risky else ""),
                "severity": "HIGH" if (risky or no_waf) else "MEDIUM", "likelihood": "Alta", "impact": "Alto" if risky else "Médio",
                "narrative": f"{len(noauth)} endpoint(s) do gateway {g['kind']} aceitam chamadas sem autorização"
                             + (" e sem WAF" if no_waf else "") + (f"; {len(risky)} deles encaminham direto para backend fora do padrão (HTTP na internet ou serviço AWS)." if risky else "."),
                "analysis": "Para cada endpoint lemos authorizationType/authorizer, parâmetros obrigatórios de header, tipo de integração "
                            "(get-resources --embed methods / get-routes + get-integrations) e o WAF de cada stage.",
                "evidence": [f"Entradas: {', '.join(entry)}", f"WAF: {g['waf']}", f"TLS: {', '.join(g['tls'])}"]
                            + [f"{e['method']} {e['path']} → auth {e['auth']}, integração {e['integration']} {e.get('backend') or ''}" for e in noauth[:10]],
                "steps": [f"Atacante descobre a API ({entry[0] if entry else g['api_id']})",
                          "Enumera paths e chama os endpoints sem token",
                          "Requisição chega ao backend" + (" HTTP/serviço AWS sem camada de autorização" if risky else ""),
                          "Abuso de lógica, extração de dados ou negação de serviço (sem WAF/throttling)" if no_waf else "Abuso de lógica ou extração de dados"],
                "components": [comp(x) for x in fs][:15],
                "mitigations": ["Authorizer em todos os métodos (Cognito/JWT, Lambda com header Authorization ou IAM)",
                                "WAF nos stages (ou CloudFront+WAF para HTTP API)", "Backends via VPC Link ou Lambda; nada de http:// na internet"],
                "origin": "Regra interna", "gateway": g["id"]})
        # 5) DNS pendurado
        dang = by.get("R53.DANGLING_S3", []) + by.get("R53.DANGLING_EB", [])
        if dang:
            paths.append({
                "pattern": "corr.dns",  # v6: agrupa caminhos da mesma regra
                "title": f"Subdomain takeover: {len(dang)} registro(s) DNS apontando para recurso inexistente",
                "severity": "HIGH", "likelihood": "Média", "impact": "Alto",
                "narrative": "O subdomínio aponta para um bucket S3 ou ambiente Elastic Beanstalk que não existe mais. Qualquer pessoa pode criar um "
                             "recurso com esse nome e servir conteúdo no seu domínio (phishing, roubo de cookies de sessão do domínio pai).",
                "analysis": "Comparamos os alvos de todos os CNAME/ALIAS das zonas públicas com buckets, distribuições, load balancers e ambientes da conta.",
                "evidence": [f"{x['resource']} → {json.dumps(x.get('evidence'))[:100]}" for x in dang[:10]],
                "steps": ["Atacante resolve o CNAME e vê o erro NoSuchBucket/ambiente inexistente",
                          "Cria o bucket/ambiente com o mesmo nome em outra conta", "Publica conteúdo malicioso no seu subdomínio"],
                "components": [comp(x) for x in dang],
                "mitigations": ["Remover os registros DNS órfãos", "Processo de descomissionamento: apagar DNS antes do recurso"],
                "origin": "Regra interna"})
        # 6) Root
        root = by.get("IAM.ROOT_KEYS", []) + by.get("IAM.ROOT_MFA", [])
        if root:
            paths.append({
                "pattern": "corr.root",  # v6: agrupa caminhos da mesma regra
                "title": "Comprometimento da conta root",
                "severity": "CRITICAL", "likelihood": "Média", "impact": "Total",
                "narrative": "A root tem access key ativa e/ou não tem MFA. Um vazamento de chave ou senha dá controle irrestrito e irrevogável por SCP da conta.",
                "analysis": "Credential report do IAM (linha <root_account>) e account summary.",
                "evidence": [x["problem"] for x in root],
                "steps": ["Chave/senha da root vaza (repositório, notebook, phishing)", "Atacante autentica como root",
                          "Desativa trilhas/detecção e cria persistência"],
                "components": [comp(x) for x in root],
                "mitigations": ["Excluir as access keys da root", "MFA físico na root", "Alarme de uso da root"],
                "origin": "Regra interna"})
        for p in paths:
            p["group"] = "correlation"
        self.attack_paths = paths

    def map_frameworks(self):
        """v4: preenche f["frameworks"] em cada achado (ver scripts/frameworks.py)."""
        frameworks.apply(self.findings)

    def red_blue(self):
        """v4: acrescenta os grupos Red Team e Blue Team aos caminhos de ataque (ver scripts/adversary.py)."""
        red, blue = adversary.Adversary(self).run()
        self.attack_paths += red + blue

    # ------------------------------------------------------------------
    # Grafo de correlacoes (aba "Correlações"): Internet -> DNS -> borda -> computacao -> dados,
    # mais security groups, roles IAM, certificados e identidades externas.
    # Camadas (tier): 0 origem externa, 1 DNS, 2 borda/entrada, 3 computacao, 4 dados, 5 suporte (SG/IAM/ACM)
    # ------------------------------------------------------------------
    def assign_ids(self):
        """IDs estaveis (hash) para itens nao-achado, usados pelos checkboxes de progresso no relatorio."""
        h = lambda *p: hashlib.sha1("|".join(str(x) for x in p).encode()).hexdigest()[:14]  # noqa: E731
        for e in self.exposure:
            e["id"] = "x" + h(self.acct, e["type"], e["resource"], e["region"])
        for p in self.attack_paths:
            # correlacao mantem a formula da v3 (progresso salvo continua valendo)
            p["id"] = "p" + h(self.acct, p["title"]) if p.get("group", "correlation") == "correlation" \
                else "p" + h(self.acct, p["group"], p.get("link") or p["title"])
        by_link = defaultdict(dict)
        for p in self.attack_paths:
            if p.get("link"):
                by_link[p["link"]][p["group"]] = p["id"]
        for p in self.attack_paths:
            if p.get("link"):
                other = "blue" if p["group"] == "red" else "red"
                p["pair"] = by_link[p["link"]].get(other)
        for v in self.versions:
            v["id"] = "v" + h(self.acct, v["service"], v["resource"], v["region"], v["component"])

    def build_graph(self):
        nodes, edges, eseen = {}, [], set()

        def node(nid, label, kind, tier, sub="", region="", keys=()):
            if nid not in nodes:
                nodes[nid] = {"id": nid, "label": str(label)[:60], "kind": kind, "tier": tier, "sub": sub,
                              "region": region, "keys": set(), "findings": [], "severity": None}
            nodes[nid]["keys"].update(k.lower() for k in keys if k)
            nodes[nid]["keys"].add(str(label).lower())
            return nid

        def edge(a, b, label=""):
            if a in nodes and b in nodes and a != b and (a, b) not in eseen:
                eseen.add((a, b))
                edges.append({"s": a, "t": b, "label": str(label)[:60]})

        INET = node("internet", "Internet", "internet", 0, "origem externa")
        # --- inventario base ---
        lb_by_dns, lb_by_arn, inst_ids, buckets = {}, {}, set(), {}
        for b in self.g("s3").get("buckets", []):
            buckets[b["Name"]] = node("s3:" + b["Name"], b["Name"], "storage", 4, "S3", b.get("Region", ""),
                                      [b["Name"], f"arn:aws:s3:::{b['Name']}"])
        for region, d in self.each("ec2"):
            for i in d.get("instances", []):
                if (i.get("State") or {}).get("Name") == "terminated":
                    continue
                iid = i["InstanceId"]
                nm = next((t["Value"] for t in i.get("Tags", []) if t.get("Key") == "Name"), "")
                inst_ids.add(iid)
                n = node("ec2:" + iid, f"{iid}" + (f" ({nm})" if nm else ""), "compute", 3, "EC2", region, [iid])
                if i.get("PublicIpAddress"):
                    nodes[n]["tier"] = 2
                for g in i.get("SecurityGroups", []):
                    if g["GroupId"] in self.sg_world:
                        sg = node("sg:" + g["GroupId"], g["GroupId"], "sg", 5, "Security Group", region, [g["GroupId"]])
                        edge(n, sg, "usa SG")
                prof = dig(i, "IamInstanceProfile.Arn")
                if prof:
                    r = node("iam:" + prof.split("/")[-1], prof.split("/")[-1], "iam", 5, "Instance profile / role", "", [prof.split("/")[-1]])
                    edge(n, r, "assume role")
        for region, d in self.each("elb"):
            for lb in d.get("load_balancers", []):
                n = node("elb:" + lb["LoadBalancerName"], lb["LoadBalancerName"], "lb", 2 if lb.get("Scheme") == "internet-facing" else 3,
                         f"ELB {lb.get('Type')}", region, [lb["LoadBalancerName"], lb.get("LoadBalancerArn")])
                lb_by_dns[(lb.get("DNSName") or "").lower()] = n
                lb_by_arn[lb.get("LoadBalancerArn")] = n
                for gid in lb.get("SecurityGroups") or []:
                    if gid in self.sg_world:
                        edge(n, node("sg:" + gid, gid, "sg", 5, "Security Group", region, [gid]), "usa SG")
            for tg in d.get("target_groups", []):
                for lbarn in tg.get("LoadBalancerArns", []):
                    src = lb_by_arn.get(lbarn)
                    for t in tg.get("Targets", []):
                        tid = t.get("Id") or ""
                        if tid.startswith("i-"):
                            tgt = node("ec2:" + tid, tid, "compute", 3, "EC2", region, [tid])
                        elif ":lambda:" in tid:
                            fn = tid.split(":")[-1]
                            tgt = node("lambda:" + fn, fn, "function", 3, "Lambda", region, [fn, tid])
                        else:
                            tgt = node("ip:" + tid, tid, "external", 3, "IP alvo", region)
                        edge(src, tgt, "TG " + (tg.get("TargetGroupName") or ""))
            for clb in d.get("classic", []):
                n = node("elb:" + clb["LoadBalancerName"], clb["LoadBalancerName"], "lb", 2, "Classic LB", region, [clb["LoadBalancerName"]])
                lb_by_dns[(clb.get("DNSName") or "").lower()] = n
                for ins in clb.get("Instances", []):
                    edge(n, node("ec2:" + ins["InstanceId"], ins["InstanceId"], "compute", 3, "EC2", region, [ins["InstanceId"]]), "instância")
        tg_to_lb = {}
        for region, d in self.each("elb"):
            for tg in d.get("target_groups", []):
                for lbarn in tg.get("LoadBalancerArns", []):
                    tg_to_lb[tg.get("TargetGroupArn")] = lb_by_arn.get(lbarn)
        for region, d in self.each("ecs"):
            for sv in d.get("services", []):
                n = node("ecs:" + sv.get("serviceName", ""), f"{sv.get('clusterName')}/{sv.get('serviceName')}", "container", 3, "ECS service", region,
                         [sv.get("serviceName"), sv.get("serviceArn"), f"{sv.get('clusterName')}/{sv.get('serviceName')}"])
                for l in sv.get("loadBalancers") or []:
                    if tg_to_lb.get(l.get("targetGroupArn")):
                        edge(tg_to_lb[l["targetGroupArn"]], n, "TG")
                for gid in dig(sv, "networkConfiguration.awsvpcConfiguration.securityGroups", []) or []:
                    if gid in self.sg_world:
                        edge(n, node("sg:" + gid, gid, "sg", 5, "Security Group", region, [gid]), "usa SG")
        for region, d in self.each("lambda"):
            for f in d.get("functions", []):
                n = node("lambda:" + f["FunctionName"], f["FunctionName"], "function", 3, f"Lambda {f.get('Runtime') or 'container'}", region,
                         [f["FunctionName"], f.get("FunctionArn")])
                if f.get("Role"):
                    rn = f["Role"].split("/")[-1]
                    edge(n, node("iam:" + rn, rn, "iam", 5, "IAM role", "", [rn, f["Role"]]), "executa como")
                if any(u.get("AuthType") == "NONE" for u in f.get("FunctionUrls", [])):
                    nodes[n]["tier"] = 2
                    edge(INET, n, "Function URL sem auth")
        for region, d in self.each("rds"):
            for i in d.get("instances", []):
                iid = i["DBInstanceIdentifier"]
                n = node("rds:" + iid, iid, "db", 4, self.rds_service(i.get("Engine")) + f" {i.get('Engine')}", region, [iid, i.get("DBInstanceArn")])
                if i.get("DBClusterIdentifier"):
                    c = node("rds:" + i["DBClusterIdentifier"], i["DBClusterIdentifier"], "db", 4, "cluster", region,
                             [i["DBClusterIdentifier"], f"{i['DBClusterIdentifier']} (cluster)"])
                    edge(c, n, "membro")
                for g in i.get("VpcSecurityGroups", []):
                    if g.get("VpcSecurityGroupId") in self.sg_world:
                        edge(n, node("sg:" + g["VpcSecurityGroupId"], g["VpcSecurityGroupId"], "sg", 5, "Security Group", region, [g["VpcSecurityGroupId"]]), "usa SG")
            for c in d.get("clusters", []):
                node("rds:" + c["DBClusterIdentifier"], c["DBClusterIdentifier"], "db", 4, self.rds_service(c.get("Engine")), region,
                     [c["DBClusterIdentifier"], f"{c['DBClusterIdentifier']} (cluster)", c.get("DBClusterArn")])
            for sn in d.get("snapshots", []) + d.get("cluster_snapshots", []):
                if "all" in (sn.get("RestoreShared") or []):
                    sid = sn.get("DBSnapshotIdentifier") or sn.get("DBClusterSnapshotIdentifier")
                    n = node("snap:" + sid, sid, "snapshot", 4, "Snapshot de banco PÚBLICO", region, [sid])
                    edge(INET, n, "restore público")
                    src = sn.get("DBInstanceIdentifier") or sn.get("DBClusterIdentifier")
                    if src and "rds:" + src in nodes:
                        edge("rds:" + src, n, "snapshot de")
        for region, d in self.each("ec2"):
            for sid in d.get("public_snapshots", []):
                edge(INET, node("snap:" + sid, sid, "snapshot", 4, "Snapshot EBS PÚBLICO", region, [sid]), "restore público")
        for region, d in self.each("opensearch"):
            for dm in d.get("domains", []):
                node("os:" + dm["DomainName"], dm["DomainName"], "search", 4, "OpenSearch", region, [dm["DomainName"], dm.get("ARN")])
        for region, d in self.each("eks"):
            for it in d.get("clusters", []):
                cl = it.get("cluster", {})
                n = node("eks:" + cl.get("name", ""), cl.get("name"), "k8s", 3, f"EKS {cl.get('version')}", region, [cl.get("name"), cl.get("arn")])
                for ng in it.get("nodegroups", []):
                    edge(n, node(f"eksng:{cl.get('name')}/{ng.get('nodegroupName')}", f"{cl.get('name')}/{ng.get('nodegroupName')}", "compute", 3,
                                 "Node group", region, [f"{cl.get('name')}/{ng.get('nodegroupName')}"]), "node group")
        # --- API Gateway: integracoes ---
        for gid, g in self.gateways.items():
            n = node("apigw:" + g["api_id"], f"{g['name']} ({g['api_id']})", "api", 2 if "PRIVATE" not in g["types"] else 3,
                     f"API Gateway {g['kind']}", g["region"], [f"{g['name']} ({g['api_id']})", g["api_id"]])
            nodes[n]["gateway"] = gid
            for e in g["endpoints"]:
                uri = e.get("backend") or ""
                lab = e["path"] if " " in (e.get("path") or "") or (e.get("path") or "").startswith("$") else f"{e['method']} {e['path']}".strip()
                if e["integration"] == "Lambda":
                    m = re.search(r"function:([^/:]+)", uri)
                    if m:
                        edge(n, node("lambda:" + m.group(1), m.group(1), "function", 3, "Lambda", g["region"], [m.group(1)]), lab)
                elif e["integration"] == "VPC Link":
                    host = re.sub(r"^https?://", "", uri).split("/")[0] or "vpc-link"
                    edge(n, node("vpclink:" + host, host, "lb", 3, "VPC Link (backend privado)", g["region"]), lab)
                elif e["integration"].startswith("Serviço AWS"):
                    m = re.search(r":s3:path/([^/{]+)", uri)
                    if m:
                        b = m.group(1)
                        edge(n, buckets.get(b) or node("s3:" + b, b, "storage", 4, "S3", "", [b]), lab + " (S3 direto)")
                    else:
                        svc = e["integration"].split("(")[-1].rstrip(")")
                        edge(n, node(f"awssvc:{g['api_id']}:{svc}", svc, "queue", 4, "Serviço AWS (integração direta)", g["region"]), lab)
                elif e["integration"].startswith("HTTP"):
                    host = re.sub(r"^https?://", "", uri).split("/")[0].split(":")[0]
                    if host:
                        edge(n, node("ext:" + host, host, "external", 3, "Backend HTTP (internet)" + (" SEM TLS" if uri.startswith("http://") else ""), ""), lab)
            for x in g["custom_domains"]:
                dn = node("dns:" + x["domain"], x["domain"], "dns", 1, "Custom domain", g["region"], [x["domain"]])
                if "PRIVATE" not in g["types"]:
                    edge(INET, dn, "resolve")
                edge(dn, n, "base path " + (x.get("basePath") or ""))
        # --- CloudFront: origens ---
        for ds in self.g("cloudfront").get("distributions", []):
            if not ds.get("Enabled"):
                continue
            label = f"{ds['Id']} ({(ds.get('Aliases') or [ds.get('DomainName')])[0]})"
            n = node("cf:" + ds["Id"], label, "cdn", 2, "CloudFront", "global", [label, ds["Id"], ds.get("ARN"), ds.get("DomainName")])
            for o in ds.get("Origins", []):
                h = (o.get("DomainName") or "").lower()
                m = re.match(r"^(.+?)\.s3[.-]", h)
                if m:
                    b = m.group(1)
                    edge(n, buckets.get(b) or node("s3:" + b, b, "storage", 4, "S3 (fora da conta?)", "", [b]), "origem S3")
                elif h in lb_by_dns:
                    edge(n, lb_by_dns[h], "origem")
                elif ".execute-api." in h:
                    aid = h.split(".")[0]
                    if "apigw:" + aid in nodes:
                        edge(n, "apigw:" + aid, "origem")
                else:
                    edge(n, node("ext:" + h, h, "external", 3, "Origem externa" + (" via HTTP" if dig(o, "CustomOriginConfig.OriginProtocolPolicy") == "http-only" else ""), ""), "origem")
        cf_by_dom = {(x.get("DomainName") or "").lower(): "cf:" + x["Id"] for x in self.g("cloudfront").get("distributions", [])}
        # --- Route 53 ---
        for z in self.g("route53").get("zones", []):
            if z.get("Private"):
                continue
            for r in z.get("Records", []):
                if r["Type"] not in ("A", "AAAA", "CNAME"):
                    continue
                name = r["Name"].rstrip(".")
                for t in [v.lower().rstrip(".") for v in r.get("Values", [])] + ([r["Alias"].lower().rstrip(".")] if r.get("Alias") else []):
                    t2 = re.sub(r"^dualstack\.", "", t)
                    tgt = cf_by_dom.get(t2) or lb_by_dns.get(t2)
                    m = re.match(r"^(.+?)\.s3(-website)?[.-]", t2)
                    if not tgt and m:
                        tgt = buckets.get(m.group(1)) or node("dangling:" + t2, m.group(1), "dangling", 2, "Bucket INEXISTENTE (takeover)", "")
                    if not tgt and t2.endswith(".elasticbeanstalk.com"):
                        tgt = node("dangling:" + t2, t2.split(".")[0], "dangling", 2, "Beanstalk INEXISTENTE (takeover)", "")
                    if not tgt and r["Type"] == "CNAME" and not t2.endswith(".amazonaws.com"):
                        tgt = node("ext:" + t2, t2, "external", 2, "CNAME para terceiro", "")
                    if tgt:
                        dn = node("dns:" + name, name, "dns", 1, "Registro DNS", "", [name])
                        edge(INET, dn, "resolve")
                        edge(dn, tgt, r["Type"])
        # --- ACM ---
        arn_to_node = {}
        for nid, n in nodes.items():
            for k in n["keys"]:
                if k.startswith("arn:"):
                    arn_to_node[k] = nid
        for region, d in self.each("acm"):
            for c in d.get("certificates", []):
                users = [arn_to_node.get((u or "").lower()) for u in c.get("InUseBy") or []]
                users = [u for u in users if u]
                if users:
                    cn = node("acm:" + (c.get("CertificateArn") or c.get("DomainName")), c.get("DomainName"), "cert", 5,
                              f"Certificado ACM ({c.get('Status')})", region, [c.get("DomainName"), c.get("CertificateArn")])
                    for u in users:
                        edge(u, cn, "certificado")
        # --- IAM: identidades externas ---
        for r in (self.g("iam").get("authorization") or {}).get("RoleDetailList", []):
            rn = r.get("RoleName")
            for st in statements(load_policy(r.get("AssumeRolePolicyDocument"))):
                if st.get("Effect") != "Allow" or not isinstance(st.get("Principal"), dict):
                    continue
                for fed in as_list(st["Principal"].get("Federated")):
                    if "githubusercontent" in fed:
                        gh = node("ext:github-actions", "GitHub Actions (OIDC)", "external", 0, "identidade federada")
                        edge(gh, node("iam:" + rn, rn, "iam", 5, "IAM role", "", [rn, r.get("Arn")]), "AssumeRoleWithWebIdentity")
                for p in as_list(st["Principal"].get("AWS")):
                    m = re.search(r"(\d{12})", str(p))
                    if m and m.group(1) != self.acct:
                        ex = node("acct:" + m.group(1), f"Conta {m.group(1)}", "external", 0, "conta AWS externa")
                        edge(ex, node("iam:" + rn, rn, "iam", 5, "IAM role", "", [rn, r.get("Arn")]), "AssumeRole")
        # --- Internet -> superficie exposta ---
        for e in self.exposure:
            key = (e.get("resource") or "").lower()
            target = None
            for nid, n in nodes.items():
                if key in n["keys"] or key.split(" ")[0] in n["keys"]:
                    target = nid
                    break
            if not target:
                target = node("exp:" + key, e["resource"], "external", 2, e["type"], e.get("region"), [key])
            if nodes[target]["tier"] > 2:
                nodes[target]["tier"] = 2
            if not any(x["t"] == target for x in edges if x["s"].startswith("dns:")):
                edge(INET, target, e["type"])
            nodes[target]["exposed"] = e.get("id")
        # --- achados por no ---
        keymap = defaultdict(list)
        for nid, n in nodes.items():
            for k in n["keys"]:
                keymap[k].append(nid)
        for f in self.findings:
            if f.get("duplicate_of") or f["check_id"] == "APIGW.INVENTORY":
                continue
            # prioridade: ARN > nome completo do recurso > primeiro token (ids como i-, sg-, vol-)
            res = (f.get("resource") or "").lower()
            hit = set(keymap.get((f.get("resource_arn") or "").lower(), [])) if f.get("resource_arn") else set()
            if not hit:
                hit = set(keymap.get(res, []))
            if not hit and f.get("resource_arn"):
                hit = set(keymap.get((short_arn(f.get("resource_arn")) or "").lower(), []))
            if not hit and re.match(r"^(i|sg|vol|snap|ami|eni|subnet|vpc|eipalloc|lt|vpn|rtb|nat)-\w+", res):
                hit = set(keymap.get(res.split(" ")[0], []))
            if f.get("gateway"):
                hit.update(nid for nid, n in nodes.items() if n.get("gateway") == f["gateway"])
            for nid in hit:
                nodes[nid]["findings"].append(f["id"])
                cur = nodes[nid]["severity"]
                if cur is None or SEV_ORDER[f["severity"]] < SEV_ORDER[cur]:
                    nodes[nid]["severity"] = f["severity"]
        for n in nodes.values():
            n["keys"] = sorted(n["keys"])[:6]
        self.graph = {"nodes": list(nodes.values()), "edges": edges}

    # ------------------------------------------------------------------
    def inventory(self):
        counts = Counter()
        for region, d in self.each("config"):
            for rc in d.get("resource_counts", []):
                counts[(region, rc.get("resourceType"))] += rc.get("count", 0)
        arn_counts = Counter()
        arn_services = Counter()
        for region, d in self.each("inventory"):
            for a in d.get("arns", []):
                p = a.split(":")
                if len(p) > 5:
                    arn_services[p[2]] += 1
                    arn_counts[(region, p[2])] += 1
        uncovered = sorted(s for s in arn_services if s not in COVERED_ARN_SERVICES)
        cfg_types = Counter()
        for (r, t), c in counts.items():
            cfg_types[t] += c
        return {"config_resource_counts": [{"region": r, "type": t, "count": c} for (r, t), c in sorted(counts.items())],
                "config_types_total": dict(cfg_types.most_common()),
                "tagged_by_service": dict(arn_services.most_common()),
                "tagged_by_region_service": [{"region": r, "service": s, "count": c} for (r, s), c in sorted(arn_counts.items())],
                "services_without_dedicated_rules": uncovered}

    def coverage(self):
        errs = self.meta.get("errors", [])
        denied = Counter((e["service"], e["operation"]) for e in errs if e["kind"] == "access_denied")
        other = Counter((e["service"], e["operation"], e["code"]) for e in errs if e["kind"] == "error")
        tools = {}
        for name in ("securityhub", "guardduty", "inspector", "config", "access_analyzer", "detect_misc"):
            st = {}
            for region, d in self.each(name):
                if name == "securityhub":
                    st[region] = d.get("enabled")
                elif name == "guardduty":
                    st[region] = d.get("enabled")
                elif name == "inspector":
                    st[region] = d.get("status") in ("ENABLED", "ENABLING")
                elif name == "config":
                    st[region] = any(s.get("recording") for s in d.get("recorder_status", []))
                elif name == "access_analyzer":
                    st[region] = any(a.get("status") == "ACTIVE" for a in d.get("analyzers", []))
                elif name == "detect_misc":
                    st[region] = d.get("macie") == "ENABLED"
            tools["macie" if name == "detect_misc" else name] = st
        gt = self.g("global_tools")
        return {"account_id": self.acct, "account_alias": self.alias, "regions": self.meta.get("regions"),
                "started": self.meta.get("started"), "finished": self.meta.get("finished"),
                "caller_arn": self.meta.get("caller_arn"), "collectors": self.meta.get("collectors"),
                "tools": tools, "trusted_advisor": (gt.get("trusted_advisor") or {}).get("available"),
                "health_api": (gt.get("health") or {}).get("available"),
                "access_denied": [{"service": s, "operation": o, "count": c} for (s, o), c in denied.most_common()],
                "errors": [{"service": s, "operation": o, "code": c, "count": n} for (s, o, c), n in other.most_common(100)],
                "notes": self.meta.get("notes", [])}


def dig(d, path, default=None):
    cur = d
    for p in path.split("."):
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return default
    return cur


def write_digest(a, run_dir, inv, cov):
    F = [f for f in a.findings if not f.get("duplicate_of")]
    sev = Counter(f["severity"] for f in F)
    L = []
    L.append(f"# Digest para análise profunda — conta {a.acct} {('(' + a.alias + ')') if a.alias else ''}")
    L.append(f"Coleta: {cov['started']} → {cov['finished']} | regiões: {len(cov['regions'] or [])} | caller: {cov['caller_arn']}")
    L.append("")
    L.append("## Contagem por criticidade (sem duplicados)")
    L.append(", ".join(f"{SEV_PT[k]}: {sev.get(k, 0)}" for k in SEV_ORDER))
    L.append("")
    L.append("## Cobertura e lacunas")
    for t, st in cov["tools"].items():
        off = [r for r, v in st.items() if not v]
        L.append(f"- {t}: habilitado em {sum(1 for v in st.values() if v)}/{len(st)} regiões" + (f" (desligado: {', '.join(off[:8])}{'...' if len(off) > 8 else ''})" if off else ""))
    L.append(f"- Trusted Advisor completo: {cov['trusted_advisor']} | AWS Health API: {cov['health_api']}")
    if cov["access_denied"]:
        L.append("- Acesso negado (cobertura incompleta): " + "; ".join(f"{d['service']}:{d['operation']}" for d in cov["access_denied"][:25]))
    L.append("")
    L.append("## Achados CRÍTICOS e ALTOS (completo, até 200)")
    L.append("| id | serviço | recurso | região | categoria | fonte | problema |")
    L.append("|---|---|---|---|---|---|---|")
    for f in [f for f in F if f["severity"] in ("CRITICAL", "HIGH")][:200]:
        L.append(f"| {f['id']} | {f['service']} | {f['resource']} | {f['region']} | {f['category']} | {f['source']} | {f['problem'][:220].replace('|', '/')} |")
    L.append("")
    L.append("## Achados MÉDIOS agrupados por regra")
    grp = defaultdict(list)
    for f in F:
        if f["severity"] == "MEDIUM":
            grp[(f["check_id"], f["service"])].append(f)
    for (cid, svc), fs in sorted(grp.items(), key=lambda x: -len(x[1]))[:120]:
        L.append(f"- [{cid}] {svc} ×{len(fs)}: {fs[0]['problem'][:160]} | ex.: {', '.join(str(x['resource']) for x in fs[:4])}")
    L.append("")
    L.append("## Achados BAIXOS/INFO (apenas contagem por regra)")
    grp = Counter((f["check_id"], f["service"]) for f in F if f["severity"] in ("LOW", "INFO"))
    L.append("; ".join(f"{c}({s})×{n}" for (c, s), n in grp.most_common(80)))
    L.append("")
    L.append("## Superfície exposta à internet")
    for e in a.exposure[:150]:
        L.append(f"- [{e.get('severity')}] {e['type']} | {e['resource']} | {e['region']} | {e['endpoint']} | "
                 f"apontamento: {e.get('finding')} | motivo: {e.get('reason')}")
    L.append("")
    L.append("## API Gateways (resumo por gateway; detalhe por endpoint em gateways.json)")
    for g in a.gateways.values():
        eps = g["endpoints"]
        L.append(f"- {g['kind']} {g['name']} ({g['api_id']}) {g['region']} | tipos {','.join(g['types'])} | stages {g['stages']} | "
                 f"WAF {g['waf']} | domínios {[x['domain'] for x in g['custom_domains']]} | endpoint padrão {'ativo' if g['default_endpoint'] else 'desabilitado'} | "
                 f"TLS {g['tls']} | {len(eps)} endpoints, {sum(1 for e in eps if not e['protected'])} sem auth, "
                 f"{sum(1 for e in eps if not e['integration_ok'])} integrações fora do padrão, {sum(1 for e in eps if e['timeout_low'])} timeouts<29s")
    L.append("")
    L.append("## Red Team / Blue Team (regras internas; a IA pode complementar com group=red|blue)")
    for p in a.attack_paths:
        if p.get("group") == "red":
            L.append(f"- RED {p['technique']['id']} {p['title']} | {p['severity']} | detectável: {p.get('detectable')}")
        elif p.get("group") == "blue" and p.get("incident"):
            L.append(f"- BLUE incidente ativo: {p['title']}")
    L.append("")
    L.append("## Inventário de versões (para pesquisa de CVE/EOL)")
    L.append("| serviço | recurso | região | componente | atual | mais recente | status |")
    L.append("|---|---|---|---|---|---|---|")
    seen = set()
    for v in a.versions:
        key = (v["service"], v["component"], v["current"])
        if key in seen and v["status"] in ("ok", "verificar"):
            continue
        seen.add(key)
        L.append(f"| {v['service']} | {v['resource']} | {v['region']} | {v['component']} | {v['current']} | {v['latest'] or '-'} | {v['status']} |")
    L.append("")
    L.append("## Inventário geral")
    L.append("Tipos (AWS Config): " + ", ".join(f"{t}={c}" for t, c in list(inv["config_types_total"].items())[:80]))
    L.append("Serviços com recursos (tag API): " + ", ".join(f"{s}={c}" for s, c in inv["tagged_by_service"].items()))
    L.append("**Serviços presentes SEM regra dedicada no motor (investigar na etapa 3):** " +
             (", ".join(inv["services_without_dedicated_rules"]) or "nenhum"))
    with open(os.path.join(run_dir, "llm_digest.md"), "w") as fh:
        fh.write("\n".join(L))


def main():
    if len(sys.argv) < 2:
        sys.exit("uso: analyze.py <pasta-da-execucao>")
    run_dir = sys.argv[1]
    a = Analyzer(run_dir)
    a.run()
    inv = a.inventory()
    cov = a.coverage()
    for name, data in (("findings", a.findings), ("versions", a.versions), ("exposure", a.exposure),
                       ("inventory", inv), ("coverage", cov), ("gateways", a.gateways),
                       ("attack_paths_rules", a.attack_paths), ("graph", a.graph)):
        with open(os.path.join(run_dir, f"{name}.json"), "w") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1, default=str)
    write_digest(a, run_dir, inv, cov)
    c = Counter(f["severity"] for f in a.findings if not f.get("duplicate_of"))
    print(json.dumps({"run_dir": run_dir, "findings": len(a.findings),
                      "por_criticidade": {k: c.get(k, 0) for k in SEV_ORDER},
                      "duplicados_marcados": sum(1 for f in a.findings if f.get("duplicate_of")),
                      "versoes": len(a.versions), "exposicao": len(a.exposure),
                      "gateways": len(a.gateways),
                      "caminhos_de_ataque_regras": Counter(p.get("group", "correlation") for p in a.attack_paths),
                      "grafo": {"nos": len(a.graph["nodes"]), "arestas": len(a.graph["edges"])},
                      "servicos_sem_regra": inv["services_without_dedicated_rules"]}, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
