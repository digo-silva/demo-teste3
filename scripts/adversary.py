"""Cenários de Red Team e Blue Team (v4) para a aba "Caminhos de ataque".

A aba passa a ter 3 grupos (campo "group" de cada item):
  correlation  cadeias que juntam achados (regras de analyze.py e Análise IA) - já existia
  red          técnicas de ataque possíveis com o que existe na conta, referenciadas no MITRE ATT&CK
  blue         para cada técnica: o que detectaria, se está ativo na conta, como conter e recuperar

Tudo é análise somente leitura: nada é executado. O campo "validate" descreve o teste que o time pode rodar
numa janela autorizada (conta de teste ou com aprovação), nunca algo que a skill faça.

Ligação Red <-> Blue: os dois itens recebem o mesmo "link"; assign_ids() de analyze.py transforma em
"pair" (id do item do outro grupo). Para evoluir: docs/RED-BLUE.md.
"""
import fnmatch
import json

MITRE = "https://attack.mitre.org/techniques/"

TACTIC = {"TA0001": "Acesso inicial", "TA0002": "Execução", "TA0003": "Persistência", "TA0004": "Escalada de privilégio",
          "TA0005": "Evasão de defesa", "TA0006": "Acesso a credenciais", "TA0008": "Movimento lateral",
          "TA0009": "Coleta", "TA0010": "Exfiltração", "TA0040": "Impacto"}

SEV_DOWN = {"CRITICAL": "HIGH", "HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "LOW", "INFO": "INFO"}


def tech(tid, name, tactic):
    return {"id": tid, "name": name, "tactic": TACTIC[tactic], "tactic_id": tactic,
            "url": MITRE + tid.replace(".", "/") + "/"}


def _as_list(v):
    return [] if v is None else (v if isinstance(v, list) else [v])


def _doc(p):
    if isinstance(p, str):
        try:
            return json.loads(p)
        except ValueError:
            return {}
    return p or {}


def _allows(stmts, action):
    """True se algum statement Allow com Resource '*' cobre a ação (wildcards de Action considerados)."""
    a = action.lower()
    for s in stmts:
        if s.get("Effect") != "Allow" or "NotAction" in s:
            continue
        res = [str(r) for r in _as_list(s.get("Resource"))]
        if not any(r == "*" or r.endswith(":*") or r.endswith("/*") for r in res):
            continue
        if any(fnmatch.fnmatch(a, str(x).lower()) for x in _as_list(s.get("Action"))):
            return True
    return False


# Métodos de escalada de privilégio no IAM (somente os que dispensam outra condição)
ESCALATION = [
    {"key": "createaccesskey", "need": ["iam:CreateAccessKey"],
     "t": ("T1098.001", "Account Manipulation: Additional Cloud Credentials", "TA0003"),
     "how": "Cria uma access key para outro usuário (inclusive administradores) e passa a agir como ele.",
     "event": "CreateAccessKey"},
    {"key": "loginprofile", "need_any": ["iam:UpdateLoginProfile", "iam:CreateLoginProfile"],
     "t": ("T1098.001", "Account Manipulation: Additional Cloud Credentials", "TA0003"),
     "how": "Define ou troca a senha de console de outro usuário e entra pelo console.",
     "event": "UpdateLoginProfile / CreateLoginProfile"},
    {"key": "passrole_lambda", "need": ["iam:PassRole", "lambda:CreateFunction"],
     "need_any": ["lambda:InvokeFunction", "lambda:CreateEventSourceMapping", "lambda:AddPermission"],
     "t": ("T1648", "Serverless Execution", "TA0002"),
     "how": "Cria uma Lambda passando uma role mais privilegiada e a executa: o código roda com as permissões dessa role.",
     "event": "CreateFunction20150331 + PassRole"},
    {"key": "lambda_update", "need": ["lambda:UpdateFunctionCode"],
     "t": ("T1648", "Serverless Execution", "TA0002"),
     "how": "Troca o código de uma Lambda existente que já usa uma role privilegiada.",
     "event": "UpdateFunctionCode20150331v2"},
    {"key": "passrole_ec2", "need": ["iam:PassRole", "ec2:RunInstances"],
     "t": ("T1578.002", "Modify Cloud Compute Infrastructure: Create Cloud Instance", "TA0005"),
     "how": "Sobe uma instância com um instance profile privilegiado e lê as credenciais pelo metadata.",
     "event": "RunInstances + PassRole"},
    {"key": "policy_change", "need_any": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy",
                                          "iam:AttachRolePolicy", "iam:AttachGroupPolicy", "iam:PutUserPolicy",
                                          "iam:PutRolePolicy", "iam:PutGroupPolicy", "iam:AddUserToGroup"],
     "t": ("T1098.003", "Account Manipulation: Additional Cloud Roles", "TA0004"),
     "how": "Anexa ou reescreve uma política dando a si mesmo administrador.",
     "event": "AttachUserPolicy / PutRolePolicy / CreatePolicyVersion"},
    {"key": "trust_change", "need": ["iam:UpdateAssumeRolePolicy"],
     "t": ("T1098.003", "Account Manipulation: Additional Cloud Roles", "TA0004"),
     "how": "Altera a trust policy de uma role privilegiada para poder assumi-la.",
     "event": "UpdateAssumeRolePolicy"},
]


class Adversary:
    def __init__(self, a):
        self.a = a
        self.F = [f for f in a.findings if not f.get("duplicate_of")]
        self.by = {}
        for f in self.F:
            self.by.setdefault(f["check_id"], []).append(f)
        cov = a.coverage()
        self.regions = cov.get("regions") or []
        self.gd = cov["tools"].get("guardduty", {})
        self.sh = cov["tools"].get("securityhub", {})
        self.cfg = cov["tools"].get("config", {})
        self.aa = cov["tools"].get("access_analyzer", {})
        # trilhas
        self.trail_regions, self.multi = set(), False
        for region, d in a.each("cloudtrail"):
            for t in d.get("trails", []):
                if t.get("IsLogging"):
                    self.trail_regions.add(t.get("HomeRegion") or region)
                    self.multi = self.multi or bool(t.get("IsMultiRegionTrail"))
        self.cwl = not self.by.get("CT.NO_CWL")
        self.gd_off_features = " ".join(f["problem"] for f in self.by.get("GD.FEATURES_OFF", []))
        self.red, self.blue = [], []

    # ---------------------------------------------------------------- utilitários
    def comp(self, f, fix=None):
        return {"resource": f["resource"], "service": f["service"], "issue": f["problem"][:220],
                "fix": fix or f["remediation"][:260], "finding_id": f["id"], "severity": f["severity"]}

    def get(self, *checks):
        out = []
        for c in checks:
            out += self.by.get(c, [])
        return out

    def regions_of(self, items):
        rs = {f.get("region") for f in items if f.get("region") and f.get("region") != "global"}
        return sorted(rs) or list(self.regions)

    def status(self, tool, regions):
        m = {"GuardDuty": self.gd, "Security Hub": self.sh, "AWS Config": self.cfg, "IAM Access Analyzer": self.aa}[tool]
        on = [r for r in regions if m.get(r)]
        off = [r for r in regions if not m.get(r)]
        if not off:
            return True, "Ativo em " + ", ".join(on)
        if not on:
            return False, "Desligado em " + ", ".join(off)
        return None, f"Ativo em {', '.join(on)}; desligado em {', '.join(off)}"

    def trail_status(self, regions):
        if self.multi:
            ok, txt = True, "Trilha multi-região registrando"
        else:
            cov = [r for r in regions if r in self.trail_regions]
            miss = [r for r in regions if r not in self.trail_regions]
            ok = True if not miss else (None if cov else False)
            txt = ("Registrando em " + ", ".join(cov) if cov else "Sem trilha") + (f"; sem trilha em {', '.join(miss)}" if miss else "")
        return ok, txt

    def add_pair(self, red, detections, contain, recover, blue_validate, gap_hint=""):
        """Cria o item Red e o item Blue ligado a ele."""
        link = red["technique"]["id"] + "|" + red["title"]
        red.update({"group": "red", "origin": red.get("origin", "Regra interna"), "link": link})
        oks = [d["ok"] for d in detections if d.get("alerts")]
        logs = [d["ok"] for d in detections if not d.get("alerts")]
        if any(o is True for o in oks):
            det = "Sim" if all(o is True for o in oks) else "Parcial"
        elif any(o is None for o in oks) or any(o for o in logs if o):
            det = "Parcial"
        else:
            det = "Não"
        sev = red["severity"] if det == "Não" else (SEV_DOWN[red["severity"]] if det == "Parcial" else "LOW")
        red["detectable"] = det
        gaps = [d for d in detections if d["ok"] is not True]
        gap = ("; ".join(f"{d['control']}: {d['status']}" for d in gaps) if gaps else "Sem lacuna nos controles avaliados.")
        if gap_hint:
            gap += " " + gap_hint
        self.red.append(red)
        self.blue.append({
            "evidence": [f"{d['control']} ({d['signal'][:90]}): {d['status']}" for d in detections],
            "mitigations": [self.fix(d) for d in gaps] or ["Manter: testar o alerta periodicamente"],
            "group": "blue", "origin": "Regra interna", "link": link,
            "title": f"Detecção: {red['short']} ({red['technique']['id']})",
            "severity": sev, "technique": red["technique"], "detectable": det,
            "narrative": {"Sim": "Os controles que alertariam essa técnica estão ativos nas regiões envolvidas.",
                          "Parcial": "Parte do sinal existe (registro ou alerta em parte das regiões), mas há lacuna para alertar a tempo.",
                          "Não": "Nenhum controle ativo geraria alerta para essa técnica hoje: o ataque passaria despercebido."}[det],
            "analysis": "Cruzamos a técnica com os controles AWS que a detectam (tipos de achado do GuardDuty, eventos do "
                        "CloudTrail, regras do Config, Access Analyzer) e com o estado de cada controle nas regiões dos recursos.",
            "detections": detections, "gap": gap,
            "contain": contain, "recover": recover, "validate": blue_validate,
            "components": [c for c in red.get("detect_components", [])],
        })

    @staticmethod
    def fix(d):
        c, st = d["control"], d["status"]
        if c == "GuardDuty":
            sig = d["signal"].split(",")[0]
            if "plano" in st:
                return "Ativar o plano " + st.split("plano ")[-1].split(" ")[0] + f" do GuardDuty para gerar {sig}"
            if "esligado em " in st:
                regs = st.split("esligado em ")[-1].split(" (")[0]
                return f"Habilitar o GuardDuty em {regs} e encaminhar {sig} para o canal de alerta"
            return f"Encaminhar {sig} do GuardDuty para o canal de alerta"
        if c.startswith("CloudTrail"):
            return f"Trilha multi-região integrada ao CloudWatch Logs, com filtro de métrica e alarme (ou regra EventBridge) para: {d['signal'][7:]}"
        if c == "AWS Config":
            return f"Habilitar o AWS Config nas regiões e as regras {d['signal']}"
        if c == "IAM Access Analyzer":
            return "Criar analisadores de acesso externo e de acesso não usado"
        return f"Rever {c}: {st}"

    def det(self, control, signal, ok_status, alerts=True):
        ok, st = ok_status
        return {"control": control, "signal": signal, "ok": ok, "status": st, "alerts": alerts}

    def gd_det(self, signal, regions, feature=None):
        ok, st = self.status("GuardDuty", regions)
        if feature and feature in self.gd_off_features and ok is not False:
            ok, st = False, st + f" (plano {feature} desligado)"
        return self.det("GuardDuty", signal, (ok, st))

    def ct_det(self, events, regions):
        ok, st = self.trail_status(regions)
        if ok is not False and not self.cwl:
            st += " · sem integração com CloudWatch Logs: registra, mas não alerta"
            return self.det("CloudTrail + alarme", f"Evento {events}", (ok, st), alerts=False)
        return self.det("CloudTrail + EventBridge", f"Evento {events}", (ok, st), alerts=self.cwl)

    def detect_gap_components(self, regions):
        out = []
        for f in self.get("GD.DISABLED", "GD.FEATURES_OFF", "CT.NO_MULTIREGION", "CT.NO_CWL", "SH.DISABLED", "CONFIG.DISABLED"):
            if f.get("region") in ("global", None) or f["region"] in regions:
                out.append(self.comp(f))
        return out

    # ---------------------------------------------------------------- IAM: escalada de privilégio
    def iam_principals(self):
        auth = (self.a.g("iam") or {}).get("authorization") or {}
        pols = {p.get("Arn"): p for p in auth.get("Policies", [])}
        groups = {g.get("GroupName"): g for g in auth.get("GroupDetailList", [])}

        def managed_docs(att):
            docs = []
            for m in att:
                p = pols.get(m.get("PolicyArn"))
                if p:
                    docs += [_doc(v.get("Document")) for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")]
            return docs

        def is_admin(att, docs):
            if any(str(m.get("PolicyArn", "")).endswith(":policy/AdministratorAccess") for m in att):
                return True
            return _allows([s for d in docs for s in _as_list(d.get("Statement"))], "iam:*") and \
                _allows([s for d in docs for s in _as_list(d.get("Statement"))], "ec2:*")

        out = []
        for u in auth.get("UserDetailList", []):
            att = list(u.get("AttachedManagedPolicies", []))
            docs = [_doc(p.get("PolicyDocument")) for p in u.get("UserPolicyList", [])] + managed_docs(att)
            for gname in u.get("GroupList", []):
                g = groups.get(gname, {})
                att += g.get("AttachedManagedPolicies", [])
                docs += [_doc(p.get("PolicyDocument")) for p in g.get("GroupPolicyList", [])] + managed_docs(g.get("AttachedManagedPolicies", []))
            out.append(("Usuário", u.get("UserName"), u.get("Arn"), att, docs, None))
        for r in auth.get("RoleDetailList", []):
            if str(r.get("Path", "")).startswith("/aws-service-role/"):
                continue
            att = r.get("AttachedManagedPolicies", [])
            docs = [_doc(p.get("PolicyDocument")) for p in r.get("RolePolicyList", [])] + managed_docs(att)
            out.append(("Role", r.get("RoleName"), r.get("Arn"), att, docs, _doc(r.get("AssumeRolePolicyDocument"))))
        res = []
        for kind, name, arn, att, docs, trust in out:
            res.append({"kind": kind, "name": name, "arn": arn, "admin": is_admin(att, docs),
                        "stmts": [s for d in docs for s in _as_list(d.get("Statement"))], "trust": trust})
        return res

    def r_privesc(self):
        P = self.iam_principals()
        admins_u = [p["name"] for p in P if p["kind"] == "Usuário" and p["admin"]]
        passable = {}
        for p in P:
            if p["kind"] == "Role" and p["admin"]:
                for s in _as_list((p["trust"] or {}).get("Statement")):
                    for svc in _as_list((s.get("Principal") or {}).get("Service")):
                        passable.setdefault(svc, []).append(p["name"])
        for p in P:
            if p["admin"]:
                continue
            hits = []
            for m in ESCALATION:
                if all(_allows(p["stmts"], x) for x in m.get("need", [])) and \
                        (not m.get("need_any") or any(_allows(p["stmts"], x) for x in m["need_any"])):
                    hits.append(m)
            if not hits:
                continue
            targets = []
            for m in hits:
                if m["key"] in ("createaccesskey", "loginprofile") and admins_u:
                    targets.append(f"usuários administradores: {', '.join(admins_u)}")
                if m["key"] == "passrole_lambda" and passable.get("lambda.amazonaws.com"):
                    targets.append("roles administradoras que confiam em Lambda: " + ", ".join(passable["lambda.amazonaws.com"]))
                if m["key"] == "passrole_ec2" and passable.get("ec2.amazonaws.com"):
                    targets.append("roles administradoras que confiam em EC2: " + ", ".join(passable["ec2.amazonaws.com"]))
            sev = "CRITICAL" if targets or any(m["key"] in ("policy_change", "trust_change") for m in hits) else "HIGH"
            t = hits[0]["t"]
            comps = [{"resource": p["name"], "service": "IAM", "severity": sev,
                      "issue": "Pode executar: " + ", ".join(sorted({a for m in hits for a in m.get('need', []) + m.get('need_any', [])[:2]})),
                      "fix": "Restringir Resource às ARNs necessárias, usar condição iam:PassedToService e permission boundary."}]
            for f in self.get("IAM.USER_ADMIN", "IAM.POLICY_ADMIN"):
                comps.append(self.comp(f))
            red = {
                "title": f"Escalada de privilégio: {p['kind'].lower()} {p['name']} consegue virar administrador",
                "short": f"escalada via {p['name']}", "severity": sev, "likelihood": "Média", "impact": "Total" if targets else "Alto",
                "technique": tech(*t),
                "techniques_extra": [tech(*m["t"]) for m in hits[1:] if m["t"][0] != t[0]],
                "narrative": f"{p['kind']} {p['name']} não é administrador, mas tem permissões que permitem se tornar um: "
                             + " ".join(m["how"] for m in hits) + (" Alvos disponíveis: " + "; ".join(targets) + "." if targets else ""),
                "analysis": "Lemos as políticas inline, gerenciadas pelo cliente e de grupo de cada identidade (get-account-authorization-details) "
                            "e procuramos combinações conhecidas de escalada de privilégio com Resource '*'. Condições (Condition) não são avaliadas: confirme antes de corrigir.",
                "evidence": [f"{p['arn']}: " + json.dumps([s for s in p['stmts'] if s.get('Effect') == 'Allow'], ensure_ascii=False)[:300]] + targets,
                "steps": [f"Atacante obtém credenciais de {p['name']} (chave vazada, pipeline comprometido ou sessão roubada)"]
                         + [m["how"] for m in hits] + ["Com privilégio de administrador, cria persistência e desliga a detecção"],
                "components": comps,
                "mitigations": ["Trocar Resource '*' pelas ARNs exatas (ex.: só as roles de deploy que o pipeline passa)",
                                "Adicionar condição iam:PassedToService e permission boundary na identidade",
                                "SCP negando iam:CreateAccessKey/UpdateLoginProfile para quem não é do time de identidade"],
                "validate": [f"Em conta de teste: rode o IAM Policy Simulator para {p['name']} nas ações listadas (só leitura).",
                             "Em janela autorizada: reproduza com Stratus Red Team (técnicas aws.persistence.iam-backdoor-user ou "
                             "aws.persistence.lambda-backdoor-function) e confirme o alerta no lado Blue.",
                             "Ferramentas de análise de caminho de IAM (como PMapper) mostram o grafo completo de escalada."],
                "detect_components": self.detect_gap_components(self.regions),
            }
            regs = list(self.regions)
            self.add_pair(red,
                          [self.gd_det("PrivilegeEscalation:IAMUser/AnomalousBehavior, Persistence:IAMUser/AnomalousBehavior", regs),
                           self.ct_det(", ".join(m["event"] for m in hits), regs),
                           self.det("IAM Access Analyzer", "Revisão de permissões não usadas", self.status("IAM Access Analyzer", regs), alerts=False)],
                          contain=[f"Desativar as access keys e revogar sessões de {p['name']} (política AWSRevokeOlderSessions em roles)",
                                   "Listar chaves e perfis de login criados no período (CreateAccessKey, UpdateLoginProfile) e remover os indevidos"],
                          recover=["Rotacionar credenciais dos usuários alvo", "Revisar políticas alteradas (CreatePolicyVersion/Put*Policy) e reverter"],
                          blue_validate=["Gerar sample findings do GuardDuty em janela combinada e confirmar que o alerta chega ao canal do time",
                                         f"Criar regra EventBridge para {hits[0]['event']} e testar com evento de teste"])

    # ---------------------------------------------------------------- outras técnicas
    def r_imds(self):
        items = self.get("EC2.IMDSV1", "EC2.LT_IMDSV1", "ASG.LC_IMDSV1")
        if not items:
            return
        regs = self.regions_of(items)
        pub = {e["resource"].split(" ")[0] for e in self.a.exposure if e.get("type") == "EC2 com IP público"}
        exposed = [f for f in items if f["resource"].split(" ")[0] in pub]
        self.add_pair({
            "title": f"Roubo de credenciais pelo metadata (IMDSv1) em {len(items)} recurso(s)",
            "short": "credenciais via IMDSv1", "severity": "CRITICAL" if exposed else "HIGH",
            "likelihood": "Alta" if exposed else "Média", "impact": "Alto",
            "technique": tech("T1552.005", "Unsecured Credentials: Cloud Instance Metadata API", "TA0006"),
            "narrative": "Com IMDSv1, uma falha de SSRF na aplicação ou execução de comando basta para ler as credenciais temporárias "
                         "da role da instância em http://169.254.169.254, sem token de sessão." + (f" {len(exposed)} delas têm IP público." if exposed else ""),
            "analysis": "MetadataOptions.HttpTokens=optional nas instâncias e launch templates, cruzado com a superfície exposta.",
            "evidence": [f"{f['resource']} ({f['region']})" for f in items[:8]],
            "steps": ["Atacante encontra SSRF ou execução de comando na aplicação",
                      "Requisita /latest/meta-data/iam/security-credentials/<role> sem token",
                      "Usa as credenciais fora da AWS até expirarem e repete para renovar"],
            "components": [self.comp(f) for f in items],
            "mitigations": ["HttpTokens=required (IMDSv2) e hop limit 1", "Padrão da conta: ec2 modify-instance-metadata-defaults com IMDSv2",
                            "SCP exigindo ec2:MetadataHttpTokens=required em RunInstances"],
            "validate": ["Em janela autorizada: Stratus Red Team aws.credential-access.ec2-steal-instance-credentials numa instância de teste com IMDSv1",
                         "Conferir com curl local que o IMDSv1 responde sem token (antes) e recusa (depois da correção)"],
            "detect_components": self.detect_gap_components(regs),
        }, [self.gd_det("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS / .InsideAWS", regs),
            self.ct_det("chamadas com credencial da instância vindas de IP externo", regs)],
            contain=["Revogar sessões da role da instância (Revoke active sessions)", "Isolar a instância trocando o security group por um sem regras"],
            recover=["Snapshot forense do volume antes de recriar", "Recriar a instância a partir de AMI limpa com IMDSv2"],
            blue_validate=["Gerar sample finding InstanceCredentialExfiltration e verificar o caminho do alerta",
                           "Repetir o teste Red e medir o tempo até o alerta"])

    def r_keys(self):
        items = self.get("IAM.ROOT_KEYS", "IAM.KEY_OLD", "IAM.KEY_UNUSED", "IAM.USER_NO_MFA")
        if not items:
            return
        regs = list(self.regions)
        root = bool(self.get("IAM.ROOT_KEYS"))
        self.add_pair({
            "title": "Uso de credenciais válidas vazadas (access keys de longa duração)",
            "short": "chaves de longa duração", "severity": "CRITICAL" if root else "HIGH", "likelihood": "Média", "impact": "Total" if root else "Alto",
            "technique": tech("T1078.004", "Valid Accounts: Cloud Accounts", "TA0001"),
            "narrative": "Chaves antigas ficam em notebooks, pipelines e repositórios. Quem achar uma entra pela API com as permissões do dono, "
                         "sem passar por MFA." + (" A root tem chave ativa: o vazamento dá controle total." if root else ""),
            "analysis": "Credential report: idade, último uso e MFA de cada identidade.",
            "evidence": [f"{f['resource']}: {f['problem'][:90]}" for f in items[:8]],
            "steps": ["Chave vaza (repositório público, log, imagem de contêiner, notebook)", "Atacante enumera permissões (sts get-caller-identity, iam list-*)",
                      "Age com as permissões do dono da chave a partir de IP externo"],
            "components": [self.comp(f) for f in items],
            "mitigations": ["Remover chaves da root e as sem uso", "Trocar chaves de pipeline por OIDC/roles temporárias", "IAM Identity Center com MFA para pessoas"],
            "validate": ["Varredura de segredos nos repositórios (git-secrets, trufflehog) em busca de AKIA*",
                         "Em janela autorizada: usar uma chave de teste de IP externo e confirmar o alerta"],
            "detect_components": self.detect_gap_components(regs),
        }, [self.gd_det("UnauthorizedAccess:IAMUser/MaliciousIPCaller, InitialAccess:IAMUser/AnomalousBehavior, Policy:IAMUser/RootCredentialUsage", regs),
            self.ct_det("ConsoleLogin/uso da root e chamadas de IPs novos", regs)],
            contain=["Desativar a chave suspeita (não apagar, para manter evidência)", "Revisar CloudTrail das últimas 24h pela AccessKeyId"],
            recover=["Rotacionar a chave e atualizar quem a usa", "Remover persistência criada (usuários, chaves, roles)"],
            blue_validate=["Alarme de uso da root (CIS 1.7) testado com login de teste", "Sample finding RootCredentialUsage"])

    def r_secrets(self):
        items = self.get("LAMBDA.SECRET_ENV", "ECS.TD_SECRET_ENV", "SSM.PARAM_PLAINTEXT", "CB.PLAINTEXT_SECRET", "GLUE.CONN_PWD")
        if not items:
            return
        regs = self.regions_of(items)
        self.add_pair({
            "title": f"Segredos em texto claro na configuração de {len(items)} recurso(s)",
            "short": "segredos na configuração", "severity": "HIGH", "likelihood": "Alta", "impact": "Alto",
            "technique": tech("T1552.001", "Unsecured Credentials: Credentials In Files", "TA0006"),
            "narrative": "Qualquer identidade com leitura de configuração (ReadOnlyAccess, por exemplo, que já está com um fornecedor) "
                         "lê senhas e tokens em variáveis de ambiente, task definitions e parâmetros String.",
            "analysis": "Nomes de variáveis e parâmetros que indicam segredo (os valores não foram lidos pela auditoria).",
            "evidence": [f"{f['service']} · {f['resource']}: {f['problem'][:80]}" for f in items],
            "steps": ["Atacante com leitura (role de fornecedor, chave de CI) lista funções, task definitions e parâmetros",
                      "Lê os valores (GetFunctionConfiguration, DescribeTaskDefinition, GetParameter)",
                      "Usa a senha do banco ou o token fora da AWS"],
            "components": [self.comp(f) for f in items],
            "mitigations": ["Mover para Secrets Manager ou SSM SecureString e referenciar pelo ARN", "Rotacionar os segredos expostos",
                            "Restringir lambda:GetFunctionConfiguration e ecs:DescribeTaskDefinition"],
            "validate": ["Em janela autorizada: Stratus Red Team aws.credential-access.ssm-retrieve-securestring-parameters (ou leitura das variáveis) com uma role de teste"],
            "detect_components": self.detect_gap_components(regs),
        }, [self.gd_det("CredentialAccess:IAMUser/AnomalousBehavior", regs),
            self.ct_det("GetFunctionConfiguration, DescribeTaskDefinition, GetParameter", regs)],
            contain=["Rotacionar imediatamente os segredos listados"],
            recover=["Revisar acessos ao banco e serviços usando as credenciais antigas"],
            blue_validate=["Consulta no CloudTrail Lake/Athena por leituras de configuração vindas de identidades fora do pipeline"])

    def r_exfil_snap(self):
        pub = self.get("EBS.SNAPSHOT_PUBLIC", "RDS.SNAPSHOT_PUBLIC", "EC2.AMI_PUBLIC")
        bpa = self.get("EBS.SNAPSHOT_BPA", "EC2.AMI_BPA")
        if not pub and not bpa:
            return
        items = pub + bpa
        regs = self.regions_of(items)
        self.add_pair({
            "title": "Exfiltração por compartilhamento de snapshot ou AMI com outra conta",
            "short": "exfiltração por snapshot", "severity": "CRITICAL" if pub else "HIGH", "likelihood": "Média", "impact": "Alto",
            "technique": tech("T1537", "Transfer Data to Cloud Account", "TA0010"),
            "narrative": "Um snapshot compartilhado com a conta do atacante (ou público) copia o disco ou o banco inteiro sem tráfego de saída visível."
                         + (f" Já existem {len(pub)} item(ns) público(s)." if pub else "") + " O bloqueio de acesso público a snapshots não está ativo.",
            "analysis": "Permissões de restauração de snapshots EBS/RDS e AMIs, e o bloqueio de acesso público por região.",
            "evidence": [f"{f['resource']} ({f['region']}): {f['problem'][:80]}" for f in items],
            "steps": ["Atacante com ec2:ModifySnapshotAttribute ou rds:ModifyDBSnapshotAttribute", "Compartilha o snapshot com a própria conta",
                      "Restaura e lê os dados fora do seu ambiente"],
            "components": [self.comp(f) for f in items],
            "mitigations": ["Remover compartilhamento público", "Ativar Snapshot e AMI Block Public Access em todas as regiões",
                            "SCP negando ModifySnapshotAttribute com createVolumePermission para contas fora da organização"],
            "validate": ["Em janela autorizada: Stratus Red Team aws.exfiltration.ec2-share-ebs-snapshot e aws.exfiltration.rds-share-snapshot"],
            "detect_components": self.detect_gap_components(regs),
        }, [self.gd_det("Exfiltration:IAMUser/AnomalousBehavior", regs),
            self.ct_det("ModifySnapshotAttribute, ModifyDBSnapshotAttribute, ModifyImageAttribute", regs),
            self.det("AWS Config", "ebs-snapshot-public-restorable-check, rds-snapshots-public-prohibited", self.status("AWS Config", regs))],
            contain=["Remover o compartilhamento (createVolumePermission / restore)"],
            recover=["Avaliar o dado exposto e notificar conforme LGPD se houver dado pessoal"],
            blue_validate=["Testar a regra do Config compartilhando um snapshot vazio de teste"])

    def r_regions(self):
        dark = [r for r in self.regions if not self.gd.get(r) and not self.multi and r not in self.trail_regions]
        if not dark:
            return
        items = [f for f in self.get("GD.DISABLED", "CT.NO_MULTIREGION", "SH.DISABLED", "CONFIG.DISABLED")]
        self.add_pair({
            "title": f"Operar sem ser visto em região sem trilha nem GuardDuty: {', '.join(dark)}",
            "short": "regiões sem visibilidade", "severity": "HIGH", "likelihood": "Média", "impact": "Alto",
            "technique": tech("T1535", "Unused/Unsupported Cloud Regions", "TA0005"),
            "narrative": "Atacantes sobem recursos (mineração, infraestrutura de ataque) em regiões que ninguém monitora. "
                         f"Em {', '.join(dark)} não há trilha registrando nem GuardDuty ativo.",
            "analysis": "Estado do CloudTrail e do GuardDuty em cada região auditada.",
            "evidence": [f"{r}: sem trilha e GuardDuty desligado" for r in dark],
            "steps": ["Atacante com credencial válida escolhe uma região sem monitoramento", "Cria instâncias ou funções lá", "Nada gera alerta"],
            "components": [self.comp(f) for f in items],
            "mitigations": ["Trilha multi-região", "GuardDuty em todas as regiões habilitadas", "SCP negando regiões que a empresa não usa"],
            "validate": ["Em janela autorizada: criar um recurso marcado na região e checar se algum alerta ou registro aparece"],
            "detect_components": [],
        }, [self.gd_det("Qualquer achado regional", dark), self.ct_det("Toda chamada de API", dark)],
            contain=["Ativar a trilha multi-região já (o histórico anterior não volta)"],
            recover=["Inventariar recursos existentes nessas regiões"],
            blue_validate=["Repetir esta auditoria e confirmar regiões verdes"])

    def r_public_vuln(self):
        for f in self.get("INSPECTOR.CVE-2024-6387"):
            iid = str(f["resource"]).split(" ")[0]
            sg = [x for x in self.get("SG.OPEN_ADMIN", "SG.OPEN_ALL") if x.get("region") == f.get("region")]
            regs = [f["region"]]
            gd_hits = [x for x in self.F if x.get("source") == "GuardDuty" and iid in str(x["resource"])]
            self.add_pair({
                "title": f"Exploração de serviço exposto: {iid} com CVE explorável",
                "short": f"exploit em {iid}", "severity": "CRITICAL", "likelihood": "Alta", "impact": "Alto",
                "technique": tech("T1190", "Exploit Public-Facing Application", "TA0001"),
                "narrative": f"{iid} tem vulnerabilidade com exploit público ({f['problem'][:80]}) e há SSH aberto para a internet na mesma região."
                             + (" O GuardDuty já registra atividade nela." if gd_hits else ""),
                "analysis": "Achado do Inspector cruzado com security groups abertos e alertas do GuardDuty no mesmo recurso.",
                "evidence": [f["problem"][:120]] + [x["problem"][:100] for x in sg[:2]] + [x["problem"][:100] for x in gd_hits[:2]],
                "steps": ["Varredura encontra a porta 22 aberta", "Exploit da CVE dá execução remota", "Movimento a partir da instância (IMDS, rede interna)"],
                "components": [self.comp(f)] + [self.comp(x) for x in sg] + [self.comp(x) for x in gd_hits],
                "mitigations": ["Aplicar o patch via SSM Patch Manager", "Fechar a porta 22 e usar Session Manager"],
                "validate": ["Varredura autenticada de vulnerabilidade a partir de rede autorizada confirmando a versão vulnerável"],
                "detect_components": self.detect_gap_components(regs),
            }, [self.det("Amazon Inspector", "Achado da CVE", (True, "Detectou a vulnerabilidade (preventivo)"), alerts=False),
                self.gd_det("Execution:Runtime/* (pós-exploração)", regs, feature="RUNTIME_MONITORING"),
                self.gd_det("UnauthorizedAccess:EC2/SSHBruteForce", regs)],
                contain=[f"Isolar {iid} (SG sem regras) se houver sinal de exploração"],
                recover=["Recriar a partir de AMI atualizada"],
                blue_validate=["Ativar GuardDuty Runtime Monitoring e gerar sample finding de execução"],
                gap_hint="Sem Runtime Monitoring, a exploração em si não gera alerta; só a varredura e o brute force.")

    def r_trust(self):
        items = self.get("IAM.ROLE_XACCOUNT_NO_EXTID")
        if not items:
            return
        regs = list(self.regions)
        self.add_pair({
            "title": "Abuso de relação de confiança com conta de terceiro (sem ExternalId)",
            "short": "confiança em terceiro", "severity": "HIGH", "likelihood": "Baixa", "impact": "Médio",
            "technique": tech("T1199", "Trusted Relationship", "TA0001"),
            "narrative": "A role pode ser assumida por outra conta sem ExternalId. Se o fornecedor atende vários clientes, outro cliente dele "
                         "pode induzi-lo a acessar sua conta (confused deputy), ou o comprometimento do fornecedor chega até você.",
            "analysis": "Trust policies com principal AWS de conta externa e sem condição sts:ExternalId.",
            "evidence": [f"{f['resource']}: {json.dumps(f.get('evidence'), ensure_ascii=False)[:120]}" for f in items],
            "steps": ["Fornecedor é comprometido ou induzido", "Assume a role na sua conta", "Lê tudo o que a role permite"],
            "components": [self.comp(f) for f in items],
            "mitigations": ["Exigir sts:ExternalId único", "Reduzir a permissão ao mínimo que o fornecedor usa", "Revisar o uso no Access Analyzer"],
            "validate": ["Conferir com o fornecedor o ExternalId e as ações que ele realmente chama (CloudTrail por userIdentity.accountId)"],
            "detect_components": self.detect_gap_components(regs),
        }, [self.det("IAM Access Analyzer", "Acesso externo à role", self.status("IAM Access Analyzer", regs)),
            self.ct_det("AssumeRole vindo da conta externa", regs)],
            contain=["Remover a trust temporariamente se houver uso fora do padrão"],
            recover=["Revisar o que a role acessou no período"],
            blue_validate=["Alerta para AssumeRole dessa role fora do horário ou de IP inesperado"])

    def incidents(self):
        """Alertas ativos do GuardDuty viram itens Blue de resposta (sem par Red)."""
        for f in [x for x in self.F if x.get("source") == "GuardDuty" and x["check_id"].startswith("GD.") and ":" in x["check_id"]]:
            name = f["check_id"][3:]
            t = tech("T1496", "Resource Hijacking", "TA0040") if name.startswith("CryptoCurrency") else \
                tech("T1110", "Brute Force", "TA0006") if "BruteForce" in name else tech("T1078.004", "Valid Accounts: Cloud Accounts", "TA0001")
            self.blue.append({
                "group": "blue", "origin": "GuardDuty", "link": "", "incident": True,
                "title": f"Alerta ativo: {name} em {f['resource']}", "severity": f["severity"], "technique": t, "detectable": "Sim",
                "narrative": "Não é hipótese: o GuardDuty já detectou essa atividade. Trate como incidente.",
                "analysis": "Achado ativo do GuardDuty importado na coleta.",
                "detections": [{"control": "GuardDuty", "signal": name, "ok": True, "status": f"Alertou em {f['region']}", "alerts": True}],
                "gap": "O alerta existe; confirme se alguém foi notificado e se há resposta em andamento.",
                "evidence": [f"{f['problem'][:160]}", f"Região {f['region']} · recurso {f['resource']}"],
                "mitigations": ["Encaminhar achados do GuardDuty (severidade média ou maior) via EventBridge para o canal de plantão",
                                "Definir runbook de resposta para este tipo de achado"],
                "contain": [f"Isolar {f['resource']} (SG sem regras, desanexar instance profile)", "Preservar evidência: snapshot do volume e logs"],
                "recover": ["Recriar a partir de AMI limpa", "Rotacionar credenciais que estavam na instância"],
                "validate": ["Verificar se o achado chegou ao canal de alerta (Security Hub/EventBridge → e-mail/Slack)"],
                "components": [self.comp(f)],
            })

    def run(self):
        for fn in (self.r_privesc, self.r_imds, self.r_keys, self.r_secrets, self.r_exfil_snap,
                   self.r_regions, self.r_public_vuln, self.r_trust, self.incidents):
            fn()
        return self.red, self.blue
