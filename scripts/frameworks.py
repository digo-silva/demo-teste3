"""Mapeamento de achados para frameworks de segurança (v4).

Cada achado recebe f["frameworks"] = [{"fw", "ctrl", "name", "why"}, ...] com:
  ZT    Zero Trust (pilares do modelo de maturidade da CISA)
  DEP   Defesa em profundidade e hardening (camada atingida; "Hardening" quando é endurecimento de configuração)
  NIST  NIST Cybersecurity Framework 2.0 (subcategoria)
  ISO   ISO/IEC 27001:2022, Anexo A (controle)
  OWASP OWASP Top 10:2025 (só achados ligados a aplicação/API/borda)

Regras:
  1. CATEGORY dá o mapeamento padrão pela categoria do achado.
  2. RULES (regex no check_id) acrescentam ou substituem (mesmo fw) entradas mais específicas.
  3. Nada aqui afirma conformidade: é evidência técnica que apoia a avaliação do controle.
Para evoluir: ver docs/FRAMEWORKS.md.
"""
import re

FW_LABEL = {"ZT": "Zero Trust", "DEP": "Defesa em profundidade e hardening", "NIST": "NIST CSF 2.0",
            "ISO": "ISO/IEC 27001:2022", "OWASP": "OWASP Top 10:2025"}
FW_ORDER = ["ZT", "DEP", "NIST", "ISO", "OWASP"]

# Nome curto de cada controle (exibido no relatório)
NAMES = {
    # Zero Trust (pilares)
    "ZT:Identidade": "Identidade: autenticação forte, menor privilégio, sem credencial longa",
    "ZT:Dispositivos": "Dispositivos e cargas: postura, patch e metadados protegidos",
    "ZT:Redes": "Redes: microssegmentação, nada aberto por padrão, tráfego cifrado",
    "ZT:Aplicações": "Aplicações e cargas: acesso autenticado e autorizado por requisição",
    "ZT:Dados": "Dados: classificação, criptografia e acesso mínimo",
    "ZT:Visibilidade": "Visibilidade e análise: logs e detecção contínua",
    "ZT:Governança": "Governança e automação: políticas aplicadas de forma consistente",
    # Defesa em profundidade
    "DEP:Borda": "Camada de borda (WAF, CloudFront, Shield, TLS na entrada)",
    "DEP:Rede": "Camada de rede (security groups, NACL, segmentação)",
    "DEP:Computação": "Camada de computação (sistema, runtime, metadados)",
    "DEP:Aplicação": "Camada de aplicação (autenticação, autorização, CORS)",
    "DEP:Dados": "Camada de dados (criptografia, acesso público)",
    "DEP:Identidade": "Camada de identidade (IAM, MFA, chaves)",
    "DEP:Detecção": "Camada de detecção e resposta (logs, GuardDuty, alarmes)",
    "DEP:Recuperação": "Camada de recuperação (backup, multi-AZ, proteção contra exclusão)",
    "DEP:Hardening": "Hardening: endurecimento de configuração (CIS, padrões seguros)",
    # NIST CSF 2.0
    "NIST:ID.AM-02": "Inventário de software, serviços e sistemas",
    "NIST:ID.AM-08": "Ciclo de vida de ativos (descomissionar o que não é usado)",
    "NIST:ID.RA-01": "Vulnerabilidades identificadas, validadas e registradas",
    "NIST:PR.AA-01": "Identidades e credenciais gerenciadas",
    "NIST:PR.AA-03": "Usuários, serviços e hardware autenticados",
    "NIST:PR.AA-05": "Permissões com menor privilégio e segregação de funções",
    "NIST:PR.DS-01": "Confidencialidade e integridade de dados em repouso",
    "NIST:PR.DS-02": "Confidencialidade e integridade de dados em trânsito",
    "NIST:PR.DS-11": "Backups criados, protegidos, mantidos e testados",
    "NIST:PR.PS-01": "Gestão de configuração aplicada",
    "NIST:PR.PS-02": "Software mantido, substituído ou removido conforme o risco",
    "NIST:PR.PS-04": "Registros de log gerados para monitoramento contínuo",
    "NIST:PR.IR-01": "Redes e ambientes protegidos contra acesso lógico indevido",
    "NIST:PR.IR-03": "Mecanismos de resiliência para situações normais e adversas",
    "NIST:DE.CM-01": "Redes e serviços de rede monitorados",
    "NIST:DE.CM-09": "Hardware, software e ambientes de execução monitorados",
    "NIST:DE.AE-02": "Eventos potencialmente adversos analisados",
    "NIST:RS.MA-01": "Plano de resposta a incidentes executado",
    # ISO/IEC 27001:2022 Anexo A
    "ISO:A.5.9": "Inventário de informações e ativos",
    "ISO:A.5.15": "Controle de acesso",
    "ISO:A.5.17": "Informações de autenticação",
    "ISO:A.5.18": "Direitos de acesso",
    "ISO:A.5.19": "Segurança na relação com fornecedores",
    "ISO:A.5.23": "Segurança no uso de serviços de nuvem",
    "ISO:A.5.26": "Resposta a incidentes de segurança",
    "ISO:A.5.30": "Prontidão de TIC para continuidade de negócios",
    "ISO:A.8.2": "Direitos de acesso privilegiado",
    "ISO:A.8.5": "Autenticação segura",
    "ISO:A.8.8": "Gestão de vulnerabilidades técnicas",
    "ISO:A.8.9": "Gestão de configuração",
    "ISO:A.8.12": "Prevenção de vazamento de dados",
    "ISO:A.8.13": "Backup das informações",
    "ISO:A.8.14": "Redundância dos recursos de processamento",
    "ISO:A.8.15": "Registro de eventos (logs)",
    "ISO:A.8.16": "Atividades de monitoramento",
    "ISO:A.8.20": "Segurança de redes",
    "ISO:A.8.21": "Segurança dos serviços de rede",
    "ISO:A.8.22": "Segregação de redes",
    "ISO:A.8.24": "Uso de criptografia",
    "ISO:A.8.25": "Ciclo de vida de desenvolvimento seguro",
    # OWASP Top 10:2025
    "OWASP:A01": "A01 Controle de acesso quebrado (inclui SSRF)",
    "OWASP:A02": "A02 Configuração incorreta de segurança",
    "OWASP:A03": "A03 Falhas na cadeia de suprimentos de software",
    "OWASP:A04": "A04 Falhas criptográficas",
    "OWASP:A06": "A06 Design inseguro",
    "OWASP:A07": "A07 Falhas de autenticação",
    "OWASP:A08": "A08 Falhas de integridade de software ou dados",
    "OWASP:A09": "A09 Falhas de log e alerta",
    "OWASP:A10": "A10 Tratamento incorreto de condições excepcionais",
}


def E(fw, ctrl, why):
    return (fw, ctrl, why)


# ---------------------------------------------------------------- padrão por categoria
CATEGORY = {
    "Identidade e acesso": [
        E("ZT", "Identidade", "Zero Trust parte da identidade: cada acesso precisa ser autenticado com força e limitado ao mínimo."),
        E("DEP", "Identidade", "Falha na camada de identidade: se ela cai, as camadas de rede e dados não seguram quem já tem credencial válida."),
        E("NIST", "PR.AA-05", "A permissão concedida vai além do necessário ou não é revisada."),
        E("ISO", "A.5.18", "Direitos de acesso devem ser concedidos, revisados e removidos de forma controlada."),
    ],
    "Exposição pública": [
        E("ZT", "Redes", "Zero Trust não confia na rede: nada deve ficar acessível da internet por padrão."),
        E("DEP", "Rede", "A camada de rede deixa o recurso alcançável de fora; resta só a próxima camada."),
        E("NIST", "PR.IR-01", "O ambiente está acessível sem restrição de origem."),
        E("ISO", "A.8.20", "Redes e serviços expostos precisam de controle de acesso e segmentação."),
    ],
    "Criptografia em trânsito": [
        E("ZT", "Redes", "Zero Trust exige tráfego cifrado mesmo dentro da rede interna."),
        E("DEP", "Borda", "Sem TLS forte na entrada, a camada de borda não protege o canal."),
        E("NIST", "PR.DS-02", "Dados em trânsito sem proteção adequada de confidencialidade e integridade."),
        E("ISO", "A.8.24", "Uso de criptografia definido e aplicado para os dados em trânsito."),
    ],
    "Criptografia em repouso": [
        E("ZT", "Dados", "O pilar de dados pede criptografia e chave sob seu controle."),
        E("DEP", "Dados", "Última camada: se o acesso falhar, o dado ainda deveria estar cifrado."),
        E("NIST", "PR.DS-01", "Dados em repouso sem proteção de confidencialidade."),
        E("ISO", "A.8.24", "Criptografia aplicada aos dados armazenados, com gestão de chaves."),
    ],
    "Criptografia pós-quântica": [
        E("ZT", "Dados", "Proteção de longo prazo contra coleta agora e decifração depois."),
        E("DEP", "Borda", "O TLS da entrada ainda não usa troca de chaves híbrida pós-quântica."),
        E("NIST", "PR.DS-02", "Preparação da proteção em trânsito para algoritmos pós-quânticos."),
        E("ISO", "A.8.24", "Política de criptografia deve prever migração de algoritmos."),
    ],
    "Disponibilidade e backup": [
        E("DEP", "Recuperação", "Falha na camada de recuperação: um incidente vira perda de dados ou indisponibilidade."),
        E("NIST", "PR.DS-11", "Backups ausentes, curtos ou sem proteção."),
        E("ISO", "A.8.13", "Cópias de segurança devem existir, ser protegidas e testadas."),
    ],
    "Logs e monitoramento": [
        E("ZT", "Visibilidade", "Sem log não há verificação contínua, que é a base do Zero Trust."),
        E("DEP", "Detecção", "Camada de detecção incompleta: um ataque pode passar sem registro."),
        E("NIST", "PR.PS-04", "Registros de log não gerados ou não disponíveis para monitoramento."),
        E("ISO", "A.8.15", "Eventos de segurança precisam ser registrados, protegidos e retidos."),
    ],
    "Detecção de ameaças": [
        E("ZT", "Visibilidade", "Detecção contínua faz parte da verificação permanente do Zero Trust."),
        E("DEP", "Detecção", "Camada de detecção desligada ou com alerta ativo."),
        E("NIST", "DE.CM-09", "Ambiente de execução não monitorado ou com evento a analisar."),
        E("ISO", "A.8.16", "Atividades anômalas devem ser monitoradas e avaliadas."),
    ],
    "Configuração": [
        E("DEP", "Hardening", "Configuração fora do padrão seguro: item de hardening."),
        E("NIST", "PR.PS-01", "Configuração segura não aplicada de forma consistente."),
        E("ISO", "A.8.9", "Configurações de segurança devem ser definidas, aplicadas e monitoradas."),
    ],
    "Recursos ociosos": [
        E("ZT", "Governança", "Recurso sem dono e sem uso amplia a superfície sem trazer valor."),
        E("DEP", "Hardening", "Remover o que não é usado reduz a superfície (hardening)."),
        E("NIST", "ID.AM-08", "Ativo fora do ciclo de vida: deveria ter sido descomissionado."),
        E("ISO", "A.5.9", "Inventário desatualizado com ativos sem uso."),
    ],
    "Versões e EOL": [
        E("ZT", "Dispositivos", "Carga com software sem suporte não atende à postura mínima exigida."),
        E("DEP", "Computação", "Camada de computação com versão sem correções de segurança."),
        E("NIST", "PR.PS-02", "Software deve ser atualizado ou substituído conforme o risco."),
        E("ISO", "A.8.8", "Versões sem suporte deixam vulnerabilidades técnicas sem correção."),
    ],
    "Vulnerabilidades (CVE)": [
        E("ZT", "Dispositivos", "Carga vulnerável não deveria receber confiança nem tráfego."),
        E("DEP", "Computação", "Vulnerabilidade explorável na camada de computação."),
        E("NIST", "ID.RA-01", "Vulnerabilidade identificada que precisa ser tratada e registrada."),
        E("ISO", "A.8.8", "Gestão de vulnerabilidades técnicas: avaliar e corrigir no prazo."),
    ],
    "Well-Architected": [
        E("NIST", "ID.AM-02", "Cargas não registradas para revisão de arquitetura."),
        E("ISO", "A.5.23", "Uso de nuvem sem revisão de segurança documentada."),
    ],
}

# ---------------------------------------------------------------- regras específicas por check_id
RULES = [
    # --- Identidade
    (r"^IAM\.(ROOT_MFA|USER_NO_MFA)$|^COGNITO\.NO_MFA", [
        E("NIST", "PR.AA-03", "Autenticação de um só fator para acesso interativo."),
        E("ISO", "A.8.5", "Autenticação segura exige MFA para acesso privilegiado e console."),
        E("OWASP", "A07", "Sem segundo fator, senha vazada ou força bruta viram acesso direto.")]),
    (r"^IAM\.(ROOT_KEYS|KEY_OLD|KEY_UNUSED)$", [
        E("ZT", "Identidade", "Credencial longa e estática contraria o Zero Trust; prefira credenciais temporárias."),
        E("NIST", "PR.AA-01", "Credenciais não rotacionadas nem revogadas quando sem uso."),
        E("ISO", "A.5.17", "Informação de autenticação deve ter ciclo de vida e rotação controlados.")]),
    (r"^IAM\.(POLICY_ADMIN|USER_ADMIN|ROLE_ADMIN_EXTERNAL|ROOT_USED)$", [
        E("ISO", "A.8.2", "Acesso privilegiado amplo e permanente, sem restrição ou elevação temporária.")]),
    (r"^IAM\.(ROLE_XACCOUNT_NO_EXTID|GITHUB_OIDC)", [
        E("ISO", "A.5.19", "Confiança em terceiro (outra conta ou provedor) sem condição que limite o uso."),
        E("OWASP", "A03", "Identidade de pipeline ou fornecedor mal restrita é vetor de cadeia de suprimentos.")]),
    (r"^IAM\.(USERS_NO_SSO|USER_DIRECT_POLICY|PASSWORD_POLICY)$", [
        E("NIST", "PR.AA-01", "Identidades fora de um provedor central e sem gestão uniforme.")]),
    # --- Rede / exposição
    (r"^SG\.OPEN_", [
        E("ZT", "Redes", "Porta aberta para 0.0.0.0/0 é o oposto de microssegmentação."),
        E("DEP", "Rede", "O security group é a camada de rede; aberto, deixa o serviço direto na internet."),
        E("ISO", "A.8.22", "Sem segregação: a origem do tráfego não é restringida.")]),
    (r"^SG\.(DEFAULT_RULES|UNUSED)$|^VPC\.DEFAULT_UNUSED$", [
        E("DEP", "Hardening", "Regra ou rede padrão não endurecida (CIS AWS Foundations).")]),
    (r"^(RDS|OS|EC)\.PUBLIC$|^(RDS|EBS)\.SNAPSHOT_PUBLIC$|^EC2\.AMI_PUBLIC$|^S3\.PUBLIC_|^SQS\.PUBLIC_POLICY$", [
        E("ZT", "Dados", "Dado acessível por qualquer conta ou pela internet, sem identidade verificada."),
        E("DEP", "Dados", "A camada de dados está aberta; nenhuma camada anterior se aplica."),
        E("ISO", "A.8.12", "Exposição pública é vazamento de dados em potencial."),
        E("OWASP", "A01", "Controle de acesso ausente no recurso de dados.")]),
    (r"^(S3\.ACCOUNT_BPA|S3\.NO_BPA|EBS\.SNAPSHOT_BPA|EC2\.AMI_BPA)$", [
        E("DEP", "Hardening", "Bloqueio de acesso público no nível da conta é a rede de proteção contra erro humano.")]),
    # --- Aplicação / borda (OWASP)
    (r"^APIGW\.(NO_AUTH|AUTH_HEADER_NOT_VALIDATED)$|^LAMBDA\.URL_NO_AUTH$|^EC\.NO_AUTH$|^OS\.NO_FGAC$", [
        E("ZT", "Aplicações", "Cada requisição deveria ser autenticada e autorizada."),
        E("DEP", "Aplicação", "Camada de aplicação sem autenticação: quem chega à URL executa a ação."),
        E("NIST", "PR.AA-03", "Serviço acessível sem autenticar o chamador."),
        E("ISO", "A.8.5", "Autenticação segura ausente no ponto de entrada."),
        E("OWASP", "A01", "Rota ou função sem controle de acesso.")]),
    (r"^(APIGW|ELB|CF)\.NO_WAF$", [
        E("DEP", "Borda", "Sem WAF, não há filtro de requisições maliciosas antes da aplicação."),
        E("OWASP", "A02", "Proteção de borda prevista e não configurada.")]),
    (r"^APIGW\.CORS_WILDCARD_CREDS$", [
        E("DEP", "Aplicação", "CORS permissivo com credenciais anula a política de mesma origem."),
        E("OWASP", "A02", "Configuração de CORS incorreta.")]),
    (r"^APIGW\.(INTEGRATION_RISK|DEFAULT_ENDPOINT_ENABLED|NO_CUSTOM_DOMAIN|NOT_DEPLOYED|DOMAIN_UNUSED)$", [
        E("DEP", "Aplicação", "Entrada da API fora do padrão (endpoint padrão, integração ou domínio)."),
        E("OWASP", "A02", "Configuração de API fora do padrão seguro.")]),
    (r"^APIGW\.TIMEOUT_LOW$", [
        E("OWASP", "A10", "Timeout baixo gera falhas parciais que precisam ser tratadas pela aplicação.")]),
    (r"^CF\.NO_SECURITY_HEADERS$|^ELB\.NO_DROP_INVALID_HEADERS$", [
        E("DEP", "Borda", "Cabeçalhos de segurança e saneamento de cabeçalhos na borda."),
        E("OWASP", "A02", "Cabeçalhos de segurança ausentes ou cabeçalhos inválidos aceitos.")]),
    (r"^(CF\.(ALLOW_HTTP|ORIGIN_HTTP|WEAK_TLS)|ELB\.(HTTP_NO_REDIRECT|WEAK_TLS|CLASSIC_PLAINTEXT)|APIGW\.(API_TLS10|API_TLS_DEFAULT|DOMAIN_TLS10)|OS\.(NO_HTTPS|WEAK_TLS))$", [
        E("OWASP", "A04", "TLS fraco ou HTTP sem criptografia no caminho da aplicação.")]),
    (r"^CF\.S3_NO_OAC$", [
        E("DEP", "Dados", "Origem S3 acessível sem passar pela borda."),
        E("OWASP", "A01", "Bucket de origem acessível diretamente, contornando a CDN.")]),
    (r"^COGNITO\.NO_THREAT_PROTECTION$", [
        E("OWASP", "A07", "Sem proteção contra credential stuffing e login anômalo.")]),
    # --- Segredos
    (r"^(LAMBDA|ECS\.TD|CB\.PLAINTEXT|SSM\.PARAM|GLUE\.CONN)", [
        E("ZT", "Dados", "Segredo visível para quem tem leitura de configuração."),
        E("NIST", "PR.AA-01", "Credencial de aplicação fora de um cofre de segredos."),
        E("ISO", "A.5.17", "Informação de autenticação armazenada sem proteção."),
        E("OWASP", "A04", "Segredo em texto claro na configuração.")]),
    (r"^SM\.NO_ROTATION$|^KMS\.NO_ROTATION$", [
        E("ISO", "A.8.24", "Gestão de chaves e segredos sem rotação.")]),
    # --- Computação / metadados
    (r"^(EC2\.IMDSV1|EC2\.LT_IMDSV1|ASG\.LC_IMDSV1)$", [
        E("ZT", "Dispositivos", "Metadados da carga sem proteção de sessão."),
        E("DEP", "Computação", "Hardening da instância: IMDSv2 impede o roubo de credencial por SSRF."),
        E("OWASP", "A01", "SSRF (parte de A01 em 2025) lê as credenciais da role pelo IMDSv1.")]),
    (r"^ECS\.(TD_ROOT_USER|TD_RW_ROOTFS|EXEC_ENABLED|TD_PRIVILEGED|TD_CAPS|TD_HOST_)|^CB\.PRIVILEGED$|^EKS\.NODEGROUP_SSH_OPEN$", [
        E("DEP", "Hardening", "Contêiner ou build sem endurecimento (root, privilegiado, FS gravável)."),
        E("ZT", "Dispositivos", "Carga com privilégio acima do necessário.")]),
    (r"^EC2\.NO_SSM$|^SSM\.PATCH_NONCOMPLIANT$", [
        E("DEP", "Hardening", "Sem gestão de patch e acesso via SSM."),
        E("NIST", "PR.PS-02", "Patch não aplicado ou instância fora da gestão.")]),
    # --- Supply chain
    (r"^ECR\.(NO_SCAN|MUTABLE_TAGS)$|^ECS\.TD_LATEST_TAG$|^INSPECTOR\.CVE-2024-3094$", [
        E("OWASP", "A03", "Imagem ou dependência sem verificação de origem e vulnerabilidades."),
        E("ISO", "A.8.25", "Pipeline de desenvolvimento sem controle de integridade dos artefatos.")]),
    (r"^ECR\.MUTABLE_TAGS$|^ECS\.TD_LATEST_TAG$", [
        E("OWASP", "A08", "Tag mutável permite trocar a imagem sem rastreabilidade.")]),
    # --- Logs / detecção
    (r"^CT\.", [
        E("NIST", "DE.CM-09", "Trilha de auditoria incompleta ou sem integridade."),
        E("OWASP", "A09", "Sem trilha confiável, ações na API da AWS não geram alerta.")]),
    (r"^(APIGW\.NO_ACCESS_LOG|ELB\.NO_ACCESS_LOGS|CF\.NO_LOGGING|S3\.NO_ACCESS_LOGGING)$", [
        E("OWASP", "A09", "Requisições da aplicação não registradas.")]),
    (r"^VPC\.NO_FLOW_LOGS$|^R53\.NO_QUERY_LOG$", [
        E("NIST", "DE.CM-01", "Tráfego de rede e DNS não monitorados."),
        E("ISO", "A.8.16", "Monitoramento de rede ausente.")]),
    (r"^(GD|SH|INSPECTOR|CONFIG|MACIE|AA)\.(DISABLED|FEATURES_OFF|PARTIAL|NOT_SCANNED)$", [
        E("ZT", "Visibilidade", "Ferramenta de verificação contínua desligada."),
        E("NIST", "DE.CM-09", "Monitoramento contínuo ausente na região."),
        E("ISO", "A.8.16", "Atividades de monitoramento não cobrem o ambiente.")]),
    (r"^GD\.[A-Z][a-z]", [
        E("NIST", "DE.AE-02", "Alerta ativo que precisa ser investigado."),
        E("ISO", "A.5.26", "Evento de segurança aberto: acionar resposta a incidente.")]),
    # --- Disponibilidade
    (r"SINGLE_AZ|NO_MULTI_AZ|SINGLE_INSTANCE|SINGLE_TASK|SINGLE_NODE|NO_FAILOVER|ONE_ZONE|FEW_BROKERS", [
        E("NIST", "PR.IR-03", "Sem redundância para falha de zona."),
        E("ISO", "A.8.14", "Redundância dos recursos de processamento.")]),
    (r"DELETION_PROTECTION|VAULT_NOT_LOCKED", [
        E("DEP", "Recuperação", "Sem proteção contra exclusão acidental ou maliciosa (ransomware)."),
        E("ISO", "A.5.30", "Continuidade depende de o recurso não poder ser apagado num passo só.")]),
    # --- DNS / domínio
    (r"^R53\.DANGLING", [
        E("ZT", "Governança", "Registro DNS sem dono: confiança herdada por um recurso que não existe."),
        E("DEP", "Borda", "Entrada do domínio aponta para recurso que outra conta pode criar."),
        E("NIST", "ID.AM-08", "Descomissionamento incompleto (DNS ficou para trás)."),
        E("OWASP", "A02", "Subdomain takeover por configuração de DNS órfã.")]),
    (r"^R53\.(NO_DNSSEC|DOMAIN_NO_LOCK|DOMAIN_NO_AUTORENEW|DOMAIN_EXPIRING)$", [
        E("DEP", "Borda", "Proteção do domínio e da resolução DNS.")]),
]
_RULES = [(re.compile(rx), ents) for rx, ents in RULES]


def map_finding(f):
    """Retorna a lista de frameworks do achado (sem duplicar fw+ctrl)."""
    out, seen = [], set()
    specific = []
    for rx, ents in _RULES:
        if rx.search(f.get("check_id", "")):
            specific.extend(ents)
    spec_fw = {e[0] for e in specific}
    base = [e for e in CATEGORY.get(f.get("category"), []) if e[0] not in spec_fw]
    for fw, ctrl, why in specific + base:
        k = (fw, ctrl)
        if k in seen:
            continue
        seen.add(k)
        out.append({"fw": fw, "ctrl": ctrl, "name": NAMES.get(f"{fw}:{ctrl}", ctrl), "why": why})
    out.sort(key=lambda x: (FW_ORDER.index(x["fw"]), x["ctrl"]))
    return out


def apply(findings):
    for f in findings:
        f["frameworks"] = map_finding(f)
    return findings
